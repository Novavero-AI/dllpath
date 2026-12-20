# dllpath

`dllpath` writes the absolute path of each DLL a Windows program imports into
the program itself, so it loads exactly those DLLs from wherever it is started.
It is the Windows counterpart of an ELF RUNPATH or a Mach-O install name, for
package managers that keep each package in a store path of its own, as Nix
does.

dllpath is being built. Its design is specified in
[Novavero-AI/nova-pkgs#16](https://github.com/Novavero-AI/nova-pkgs/issues/16),
and nova-pkgs, the package set of [nova-nix](https://github.com/Novavero-AI/nova-nix),
runs it on every Windows program it builds.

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
   slot with the DLL's absolute path, and updates the PE checksum. Nothing
   moves and no other byte changes, so a rewrite is reproducible.
3. Windows then loads each DLL from the path the program names: from any
   directory, and through a link to the program.

A file linked without the section is left as it is.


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
linked as NAME. PATH must be absolute with a drive letter (optionally with
the `\\?\` prefix), end in NAME, fit the slot and stay within the loader's
limit; slashes are written as backslashes. dllpath refuses a relative path,
and one rooted on the current drive (`\nix\store\...`): Windows resolves
those against the current directory or drive of the process, not the
directory of the program, so the DLL a program loaded would depend on where
it was started from.

`--revert NAME`, repeatable, writes back the name the import was linked
with, in the linker's spelling, undoing any path, and the checksum is
updated. Once every import is reverted, the file is byte for byte what the
linker wrote. `--replace` and `--revert` may be mixed in one call.

```console
> dllpath --revert hello.dll hello.exe
```

dllpath refuses the whole file, changing nothing, if any `--replace` or
`--revert` cannot be done, and refuses a signed file: sign after dllpath.
[FORMAT.md](FORMAT.md) describes the section and what dllpath checks before
it writes.

## Building

`make`, `make check` and `make install PREFIX=...` with any C99 compiler;
set `EXEEXT=.exe` for Windows where the environment does not set
`OS=Windows_NT`. `make fuzz` builds a libFuzzer target with clang.

## Credits

dllpath is built on [fixPath](https://github.com/nixcloud/fixPath) by
Joachim Schiele: the idea of having the linker reserve room for each DLL name,
the section format dllpath's extends, and the GNU ld change the linker side is
ported from ([nixcloud/binutils-gdb](https://github.com/nixcloud/binutils-gdb/tree/ld-fixpath),
branch `ld-fixpath`). Joachim maintains dllpath.

## License

dllpath is licensed under the [Apache License 2.0](LICENSE).
