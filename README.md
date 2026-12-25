# dllpath

`dllpath` writes the absolute path of each DLL a Windows program imports into
the program itself, so it loads exactly those DLLs from wherever it is started.
It is the Windows counterpart of an ELF RUNPATH or a Mach-O install name, for
package managers that keep each package in a store path of its own, as Nix
does.

[nova-pkgs](https://github.com/Novavero-AI/nova-pkgs) runs it in its
[fixup phase](https://github.com/Novavero-AI/nova-pkgs/blob/main/pkgs/stdenv/windows/setup-hooks/dll-paths.sh)
on each program and DLL a build produces.

## How it works

A linker writes each imported DLL by its bare name, which Windows looks up
through a search order. A store path is longer than that name, and a binary
cannot grow a string in place: code reaches the data behind it by fixed
addresses that nothing records. So the room is reserved when the program is
linked, and dllpath fills it in afterwards.

1. GNU ld, given `--enable-dllpath-section`, pads each imported DLL name,
   static and delay-loaded, to a fixed size (`--dllpath-size=N`, 301 bytes by
   default) and records each slot in a `.dllpath` section.
2. dllpath reads the program's import and delay import tables, overwrites the
   slot of each DLL it is given a path for with that path, and updates the PE
   checksum if its field is not zero, as it is where the linker wrote one.
   Nothing moves and no other byte changes, so a rewrite is reproducible.
3. Windows then loads each of those DLLs from the path the program names: from
   any directory, and through a link to the program. An import given no path
   keeps its bare name, which suits a DLL of Windows itself.

## What it needs

A program linked with `--enable-dllpath-section`, an option that nova-pkgs'
[patch](https://github.com/Novavero-AI/nova-pkgs/blob/main/pkgs/ladder/binutils-native-x86_64/dllpath.patch)
adds to GNU ld 2.46. A file linked without the section has no slots. `--list`
shows its imports with `none` for the slot, and `--replace` and `--revert`
refuse it, exit 1 and write nothing.

On Windows, [nova-nix](https://github.com/Novavero-AI/nova-nix) builds dllpath
from nova-pkgs, as `.\result\bin\dllpath.exe`:

```console
> nova-nix build '<nova-pkgs>' -A dllpath
```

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
linked as NAME. PATH is ASCII and absolute with a drive letter, ends in NAME,
and with its terminating NUL fits the slot and the loader's limit of 260 bytes.
Its parts are separated by `/` or `\` and written with `\`:
`C:/nix/store/x/bin/hello.dll` is written as `C:\nix\store\x\bin\hello.dll`.
[What dllpath checks](docs/reference/dllpath-section.md#what-dllpath-checks)
lists every rule a path keeps to.

`--revert NAME`, repeatable, writes back the name the import was linked
with, in the linker's spelling, undoing any path. Once every import is
reverted, the file is byte for byte what the linker wrote. `--replace` and
`--revert` may be mixed in one call, naming each DLL once.

```console
> dllpath --revert hello.dll hello.exe
```

`--` ends the options, so a FILE may be named like one. dllpath exits 0 on
success, 1 on an error and 2 on a usage error.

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

`make`, `make check` and `make install PREFIX=...`, with GNU make and GCC or
clang. A mingw-w64 compiler, recognised by its target, builds `dllpath.exe`,
which starts at `wmain`, as MinGW calls it with `-municode`; `EXEEXT` and
`UNICODE_FLAGS` replace the extension and that flag for another toolchain.
`make check` builds and runs the program and its tests. `make fuzz` builds a
libFuzzer target with clang.

## Credits

dllpath is built on [fixPath](https://github.com/nixcloud/fixPath) by
Joachim Schiele: the idea of having the linker reserve room for each DLL name,
the section format dllpath's extends, and the GNU ld change the linker side is
ported from ([nixcloud/binutils-gdb](https://github.com/nixcloud/binutils-gdb/tree/ld-fixpath),
branch `ld-fixpath`). Joachim maintains dllpath.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
Planned work is on the [Nova roadmap](https://github.com/orgs/Novavero-AI/projects/1).
Report security issues privately, as [SECURITY.md](SECURITY.md) says, not in a
public issue.

## License

dllpath is licensed under the [Apache License 2.0](LICENSE).
