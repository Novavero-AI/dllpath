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

## Credits

dllpath is built on [fixPath](https://github.com/nixcloud/fixPath) by
Joachim Schiele: the idea of having the linker reserve room for each DLL name,
the section format dllpath's extends, and the GNU ld change the linker side is
ported from ([nixcloud/binutils-gdb](https://github.com/nixcloud/binutils-gdb/tree/ld-fixpath),
branch `ld-fixpath`). Joachim maintains dllpath.

## License

dllpath is licensed under the [Apache License 2.0](LICENSE).
