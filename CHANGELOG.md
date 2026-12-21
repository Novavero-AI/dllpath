# Changelog

## 0.1.0 - 2026-12-21

The first release. dllpath writes the absolute path of each DLL a Windows
program imports into the program itself, so it loads those DLLs from wherever
it is started.

- **`--list` shows a PE file's imports.** The first line gives the `.dllpath`
  section's format version and slot size, and each import has a line with its
  kind (static or delay-loaded), whether it has a slot, the name it was linked
  as and the name it holds now.
- **`--replace NAME PATH` writes a path into an import's slot.** The path is
  checked as the Windows loader reads it: ASCII, absolute with a drive letter,
  ending in the DLL's name and within the loader's 260-byte limit, with `/` or
  `\` accepted as a separator and written as `\`.
- **`--revert NAME` writes back the name the linker wrote.** With every import
  reverted the file is byte for byte what the linker produced.
- **A write changes only the bytes of its slot and the PE checksum.** The
  file is opened for writing only when a byte changes, so an operation that
  finds its slot as it would write it succeeds on a read-only file. A signed
  file, a malformed one and one larger than 2 GiB are refused and left as they
  are.
- **The section format is documented.** [docs/reference/dllpath-section.md](docs/reference/dllpath-section.md)
  describes the `.dllpath` section and what dllpath checks before it writes.
- **It builds as strict C99 with GCC and clang** on Linux, macOS and Windows,
  where a mingw-w64 compiler builds `dllpath.exe`. `make check` builds and
  runs the program and its tests.
