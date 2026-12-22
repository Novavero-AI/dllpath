# The `.dllpath` section, format version 3

A linker that reserves room for each imported DLL name (GNU ld given
`--enable-dllpath-section`) writes a section named `.dllpath` into the image.
It tells `dllpath` where each slot is, how big the slots are, and which DLL
each held when the file was linked.

Every field is little-endian.

| Offset          | Size | Field                                                   |
| --------------- | ---- | ------------------------------------------------------- |
| 0               | 4    | `version`, 3                                             |
| 4               | 4    | `slot_size`: the bytes each slot reserves, NUL included |
| 8               | 4    | `n_static`: slots of the import table                    |
| 12              | 4    | `n_delayed`: slots of the delay import table             |
| 16              | 8 n  | one entry per slot, `n = n_static + n_delayed`           |
| 16 + 8 n        |      | the DLL names, one per entry in the same order, each NUL-terminated |

Each entry is two 4-byte fields:

| Offset | Size | Field                                                              |
| ------ | ---- | ------------------------------------------------------------------ |
| 0      | 4    | `slot_rva`: the RVA of the slot, the DLL name the descriptor names |
| 4      | 4    | `desc_rva`: the RVA of that descriptor                             |

The first `n_static` entries describe descriptors of the import table
(`IMAGE_IMPORT_DESCRIPTOR`, data directory 1), and the remaining `n_delayed`
describe those of the delay import table (`ImgDelayDescr`, data directory 13).
The entries may be in any order within each group.

A slot is `slot_size` bytes: the name the DLL was linked as, a NUL, and zeros
to the end of the slot. The linker fills each slot's bytes after the name with
zeros, and dllpath checks that they are zero. A path dllpath writes is
followed by zeros in the same way.

## The tables

The import table ends at the first descriptor whose `Name` or `FirstThunk` is
zero, as the Windows loader reads it. The delay import table ends at the first
descriptor whose `rvaDLLName` is zero. A delay import descriptor of a 32-bit
image whose `grAttrs` bit 0 (`dlattrRva`) is clear holds virtual addresses,
which dllpath converts to RVAs with the image base. A descriptor of a 64-bit
image holds RVAs whether or not the bit is set, since 32 bits cannot hold an
address there.

## What dllpath checks

Before it reads or writes a slot, dllpath checks the following, and refuses
the file, naming what is wrong, if any check fails.

The image:

- It starts with an MZ header and holds a PE signature at the offset the
  header gives, a PE32 or PE32+ optional header with its fixed fields, and
  the whole section table.
- It has at most 96 sections, the limit Microsoft's PE format documentation
  gives for the Windows loader. The sections ascend in address and none starts
  inside the one before it, which holds the addresses from its start for its
  `VirtualSize` (`SizeOfRawData` where that is zero), so that an address is in
  one section only.
- `FileAlignment` is a power of two from 512 to 65536, and the file offset
  of each section's data (`PointerToRawData`) is a multiple of it, for each
  section that has data, as the PE format requires. A loader that rounds an
  offset down would read other bytes than dllpath does.
- At most one section is named `.dllpath`.

The tables:

- Each table ends within 4096 descriptors, and each of its descriptors lies
  in one section.
- Each descriptor's DLL name lies in one section, is not empty, holds no
  control character (a byte below 0x20 or 0x7f) and ends with a NUL inside
  the section and within 65536 bytes.
- A delay import descriptor of a 32-bit image that holds virtual addresses
  names one at or above the image base.

The section:

- It holds its 16-byte header and its entries and names: `n_static` and
  `n_delayed` fit in what it holds, and each entry has a name that is not
  empty, holds no control character and ends with a NUL.
- `version` is 3 and `slot_size` is between 2 and 65536.
- Each entry's `desc_rva` is a descriptor of its table, and that descriptor's
  name RVA is the entry's `slot_rva`. No descriptor has two entries.
- Every descriptor of both tables has an entry, so no DLL keeps a name that
  has no room for a path.

The slots:

- All `slot_size` bytes of each slot lie inside the part of one section that
  comes from the file: the smaller of the section's `VirtualSize` and
  `SizeOfRawData` (`SizeOfRawData` where `VirtualSize` is zero), and not past
  the end of the file.
- Each slot holds a NUL-terminated name that is the entry's name or an
  absolute path, with a drive letter, ending in it, compared without regard
  to case. Every byte after the NUL is zero. A path that another tool wrote
  with the `\\?\` prefix is read as the path it is.
- No two slots share a byte.
- No slot touches the headers (every byte below `SizeOfHeaders`, or below the
  end of the section table where that is later), the raw data of the
  `.dllpath` section, or a table of import descriptors: the descriptors of
  the import table and of the delay import table, and the descriptor that
  ends each.

The path that `--replace` writes into a slot:

- It is ASCII, since the loader reads an import name in the process's code
  page, holds none of the characters `"*<>?|` or a control character, and has
  no colon but the drive's.
- It is absolute: a drive letter, a colon and a separator. Windows resolves a
  relative path, or one rooted on the current drive (`\nix\store\...`),
  against the current directory or drive of the process, so the DLL a program
  loads would depend on where it was started from.
- Its parts are separated by `/` or `\`, and the slot holds `\` in each
  place. A part that is empty (two separators in a row, or a separator at the
  end), `.` or `..` is refused, and so is one that ends in a period or a
  space, which Windows drops, and the `\\?\` prefix, since a path within
  the loader's limit does not need it.
- It ends in the name the import was linked as, compared without regard to
  case, and with its NUL it is at most 260 bytes and fits the slot.

The linker places each slot in the import names area. dllpath does not know
what the bytes around a slot mean, so the parts above are the only ones it
protects, and a write changes only the bytes of its slot and the checksum
field.

A write is refused, changing nothing, for a signed file (a certificate table
with a size), for a name no import has, and for a name whose imports have no
slot because the file has no `.dllpath` section.
