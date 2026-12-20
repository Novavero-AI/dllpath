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

## What dllpath checks

Before it reads or writes a slot, dllpath checks the following, and refuses
the file, naming what is wrong, if any check fails:

- `version` is 3 and `slot_size` is between 2 and 65536.
- Each entry's `desc_rva` is a descriptor of its table, and that descriptor's
  name RVA is the entry's `slot_rva`. No descriptor has two entries.
- Every descriptor of both tables has an entry, so no DLL keeps a name that
  has no room for a path.
- All `slot_size` bytes of each slot lie inside one section's raw data.
- Each slot holds a NUL-terminated name that is the entry's name or an
  absolute path, with a drive letter, ending in it, compared without regard
  to case.

## Version history

- **2** (fixPath): `version`, `slot_size`, `n_static`, `n_delayed`, the names,
  and a URL. It recorded no addresses, so a rewriter had to pair names with
  descriptors by their order.
- **3** (dllpath): each slot's address and its descriptor's address are
  recorded, and the URL is gone.
