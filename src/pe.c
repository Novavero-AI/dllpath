/* dllpath: the PE parser and the slot writer.  Every offset read from the
   file is checked against its size before it is used, since dllpath runs on
   whatever a build produces.

   SPDX-License-Identifier: Apache-2.0 */

#include "pe.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Data directories.  */
#define DIR_IMPORT 1
#define DIR_SECURITY 4
#define DIR_DELAY_IMPORT 13

#define IMPORT_DESC_SIZE 20
#define DELAY_DESC_SIZE 32
#define SECTION_HEADER_SIZE 40

/* FileAlignment, the unit of the file offsets of section data, is a power of
   two from 512 to 64 KiB.  */
#define MIN_FILE_ALIGNMENT 512
#define MAX_FILE_ALIGNMENT 65536

/* The most bytes a slot reserves, and so the most a DLL name is read for: 64
   KiB is far past the loader's limit on a name, and it keeps the bytes a
   parse scans for each name short.  */
#define MAX_SLOT_SIZE 65536

/* What name_length returns where there is no length to return.  */
#define NAME_MALFORMED (-1)  /* empty, or holding a control character */
#define NAME_UNENDED (-2)    /* no NUL within the bytes read */

/* The most of a path an error message quotes, so that the reason that
   follows it always fits in the message.  */
#define PATH_SHOWN 160

/* The imports array starts with room for this many and doubles when full.  */
#define INITIAL_IMPORT_CAPACITY 16

struct section
{
  uint32_t va;
  uint32_t span;   /* the addresses the section holds: VirtualSize, or
                      SizeOfRawData where that is zero */
  uint32_t extent; /* the bytes that come from the file */
  uint32_t raw_len; /* the bytes of SizeOfRawData that lie in the file */
  size_t ptr;
  char name[9];
};

struct parser
{
  struct dllpath_image *img;
  struct section sections[DLLPATH_MAX_SECTIONS];
  size_t n_sections;
  uint32_t dir_rva[16];
  uint32_t dir_size[16];
  size_t headers_end;   /* the headers are the bytes below this offset */
  size_t table_end_off[2]; /* the file offset of the descriptor that ends
                              each table, by enum dllpath_kind */
  int has_table[2];     /* the file has each table */
  size_t capacity;      /* imports the array has room for */
  size_t n_static;      /* of the imports, those of the import table */
  char *err;
};

/* Write a printf-style message into ERR.  */
static void
report_failure (char *err, const char *fmt, ...)
{
  va_list ap;

  va_start (ap, fmt);
  vsnprintf (err, DLLPATH_ERROR_SIZE, fmt, ap);
  va_end (ap);
}

/* Report a failure and evaluate to -1.  A macro, so that every
   `return fail (...)` visibly returns -1: Clang's static analyzer does not
   take a variadic function's return value as known, and would treat a failed
   parse as one that may have succeeded.  */
#define fail(...) (report_failure (__VA_ARGS__), -1)

/* A broken invariant is a defect in dllpath, not a fault of the file it
   reads, so it aborts in every build: an assert compiled out by NDEBUG would
   let the write that follows go on.  */
#define INVARIANT(cond)                                                      \
  do                                                                         \
    {                                                                        \
      if (!(cond))                                                           \
        {                                                                    \
          fprintf (stderr, "dllpath: broken invariant: %s\n", #cond);        \
          abort ();                                                          \
        }                                                                    \
    }                                                                        \
  while (0)

static uint16_t
get16 (const unsigned char *p)
{
  return (uint16_t) (p[0] | (p[1] << 8));
}

static uint32_t
get32 (const unsigned char *p)
{
  return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16)
         | ((uint32_t) p[3] << 24);
}

static uint64_t
get64 (const unsigned char *p)
{
  return (uint64_t) get32 (p) | ((uint64_t) get32 (p + 4) << 32);
}

static void
put32 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char) v;
  p[1] = (unsigned char) (v >> 8);
  p[2] = (unsigned char) (v >> 16);
  p[3] = (unsigned char) (v >> 24);
}

/* Whether OFF + LEN bytes lie inside the file.  */
static int
in_file (const struct dllpath_image *img, size_t off, size_t len)
{
  return off <= img->size && len <= img->size - off;
}

/* The file offset of LEN bytes at RVA, all inside one section's raw data,
   and the bytes from there to the end of that data.  Return 0, or -1.  OFF
   and ROOM may be NULL.  */
static int
rva_to_off (const struct parser *ps, uint32_t rva, size_t len,
            size_t *off, size_t *room)
{
  size_t i;

  for (i = 0; i < ps->n_sections; i++)
    {
      const struct section *s = &ps->sections[i];
      uint32_t delta;

      if (rva < s->va)
        continue;
      delta = rva - s->va;
      if (delta >= s->extent || len > s->extent - delta)
        continue;
      if (off)
        *off = s->ptr + delta;
      if (room)
        *room = s->extent - delta;
      return 0;
    }
  return -1;
}

static int
ascii_casecmp (const char *a, const char *b)
{
  for (;; a++, b++)
    {
      int ca = (unsigned char) *a, cb = (unsigned char) *b;

      if (ca >= 'A' && ca <= 'Z')
        ca += 'a' - 'A';
      if (cb >= 'A' && cb <= 'Z')
        cb += 'a' - 'A';
      if (ca != cb)
        return ca - cb;
      if (ca == 0)
        return 0;
    }
}

int
dllpath_name_equal (const char *a, const char *b)
{
  return ascii_casecmp (a, b) == 0;
}

/* The part of PATH after its last backslash or slash.  */
static const char *
base_name (const char *path)
{
  const char *p, *base = path;

  for (p = path; *p; p++)
    if (*p == '\\' || *p == '/')
      base = p + 1;
  return base;
}

/* The prefix that has Windows take the rest of a path as it is.  */
#define LONG_PATH_PREFIX "\\\\?\\"

/* Whether PATH, with backslashes, starts with the long path prefix.  */
static int
has_long_path_prefix (const char *path)
{
  return strncmp (path, LONG_PATH_PREFIX, strlen (LONG_PATH_PREFIX)) == 0;
}

/* The part of PATH, with backslashes, that follows its long path prefix, or
   PATH itself where it has none.  A slot may hold a path with the prefix,
   which a file can get from another tool, though dllpath writes none.  */
static const char *
skip_prefix (const char *path)
{
  return has_long_path_prefix (path) ? path + strlen (LONG_PATH_PREFIX) : path;
}

/* Whether PATH, with backslashes, is absolute: a drive letter, a colon and
   a backslash, after any long path prefix.  A path without them resolves
   against the process's current directory or drive, not the program's, so
   the DLL it loads depends on where the program is started from.  */
static int
is_absolute_path (const char *path)
{
  const char *p = skip_prefix (path);

  return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))
         && p[1] == ':' && p[2] == '\\';
}

/* Whether PATH holds only ASCII characters.  The loader reads an import name
   in the process's code page, so a character outside ASCII would load a
   different file than the one named, or none.  */
static int
is_ascii (const char *path)
{
  for (; *path; path++)
    if ((unsigned char) *path >= 0x80)
      return 0;
  return 1;
}

/* Whether PATH, with backslashes, holds only what Windows allows in a path:
   no control character, none of "*<>?|, and no colon but the drive's.  */
static int
is_valid_path (const char *path)
{
  const char *p = skip_prefix (path);
  size_t i;

  for (i = 0; p[i]; i++)
    if ((unsigned char) p[i] < 0x20 || p[i] == 0x7f
        || strchr ("\"*<>?|", p[i]) || (p[i] == ':' && i != 1))
      return 0;
  return 1;
}

/* Why PATH, absolute and with backslashes, is not a plain path to a file, or
   NULL where it is: a "." or ".." component names a directory by where the
   path has been, which Windows settles before the loader opens the file; an
   empty component is a doubled separator, or a path that ends in one; and
   Windows drops a period or a space that ends a component, so the loader
   would open another file than the one the path names.  */
static const char *
component_fault (const char *path)
{
  const char *start = skip_prefix (path) + 3; /* after the drive and its
                                                 backslash */

  for (;;)
    {
      const char *end = strchr (start, '\\');
      size_t length = end ? (size_t) (end - start) : strlen (start);

      if (length == 0)
        return end ? "has two separators in a row"
                   : "ends in a separator, not in a file name";
      if ((length == 1 && start[0] == '.')
          || (length == 2 && start[0] == '.' && start[1] == '.'))
        return "has a . or .. component; give the path it resolves to";
      if (start[length - 1] == '.' || start[length - 1] == ' ')
        return "has a component that ends in a period or a space, which "
               "Windows drops";
      if (!end)
        return NULL;
      start = end + 1;
    }
}

/* The length of the name at P, which must end within ROOM bytes, and within
   MAX_SLOT_SIZE, and hold no control character.  Return it, or NAME_MALFORMED
   or NAME_UNENDED.  */
static long
name_length (const unsigned char *p, size_t room)
{
  size_t i;

  if (room > MAX_SLOT_SIZE)
    room = MAX_SLOT_SIZE;
  for (i = 0; i < room; i++)
    {
      if (p[i] == 0)
        return i == 0 ? NAME_MALFORMED : (long) i;
      if (p[i] < 0x20 || p[i] == 0x7f)
        return NAME_MALFORMED;
    }
  return NAME_UNENDED;
}

/* Check that the sections ascend in address and none overlaps the one before
   it, as the PE format requires of an image.  An address is then in at most
   one section, so the first section rva_to_off finds is the only one.  */
static int
check_section_order (const struct parser *ps)
{
  size_t i;

  for (i = 1; i < ps->n_sections; i++)
    {
      const struct section *before = &ps->sections[i - 1];
      const struct section *s = &ps->sections[i];

      if (s->va < before->va)
        return fail (ps->err, "section %lu starts at 0x%lx, before section "
                     "%lu at 0x%lx; the sections ascend in address",
                     (unsigned long) i, (unsigned long) s->va,
                     (unsigned long) (i - 1), (unsigned long) before->va);
      if ((uint64_t) s->va < (uint64_t) before->va + before->span)
        return fail (ps->err, "section %lu starts at 0x%lx, inside section "
                     "%lu, which starts at 0x%lx and holds 0x%lx bytes",
                     (unsigned long) i, (unsigned long) s->va,
                     (unsigned long) (i - 1), (unsigned long) before->va,
                     (unsigned long) before->span);
    }
  return 0;
}

static int
parse_headers (struct parser *ps)
{
  struct dllpath_image *img = ps->img;
  const unsigned char *d = img->data;
  size_t pe, opt, dirs, sec;
  uint16_t magic, opt_size;
  uint32_t n_dirs, file_align, size_of_headers, i;

  if (img->size < 0x40 || d[0] != 'M' || d[1] != 'Z')
    return fail (ps->err, "not a PE file: no MZ header");
  pe = get32 (d + 0x3c);
  if (!in_file (img, pe, 24) || memcmp (d + pe, "PE\0\0", 4) != 0)
    return fail (ps->err, "not a PE file: no PE signature");

  ps->n_sections = get16 (d + pe + 6);
  if (ps->n_sections > DLLPATH_MAX_SECTIONS)
    return fail (ps->err, "the file has %lu sections, and the Windows loader "
                 "accepts at most %d", (unsigned long) ps->n_sections,
                 DLLPATH_MAX_SECTIONS);
  opt_size = get16 (d + pe + 20);
  opt = pe + 24;
  if (!in_file (img, opt, opt_size) || opt_size < 2)
    return fail (ps->err, "the optional header is truncated");

  magic = get16 (d + opt);
  if (magic == 0x10b)
    {
      if (opt_size < 96)
        return fail (ps->err, "the optional header is truncated");
      img->pe32plus = 0;
      img->image_base = get32 (d + opt + 28);
      n_dirs = get32 (d + opt + 92);
      dirs = 96;
    }
  else if (magic == 0x20b)
    {
      if (opt_size < 112)
        return fail (ps->err, "the optional header is truncated");
      img->pe32plus = 1;
      img->image_base = get64 (d + opt + 24);
      n_dirs = get32 (d + opt + 108);
      dirs = 112;
    }
  else
    return fail (ps->err, "unknown optional header magic 0x%x", magic);

  file_align = get32 (d + opt + 36);
  if (file_align < MIN_FILE_ALIGNMENT || file_align > MAX_FILE_ALIGNMENT
      || (file_align & (file_align - 1)) != 0)
    return fail (ps->err, "the file alignment is %lu, not a power of two "
                 "from %d to %d", (unsigned long) file_align,
                 MIN_FILE_ALIGNMENT, MAX_FILE_ALIGNMENT);

  size_of_headers = get32 (d + opt + 60);
  img->checksum_off = opt + 64;
  if (n_dirs > 16)
    n_dirs = 16;
  if (n_dirs > (opt_size - dirs) / 8)
    n_dirs = (uint32_t) ((opt_size - dirs) / 8);
  for (i = 0; i < n_dirs; i++)
    {
      ps->dir_rva[i] = get32 (d + opt + dirs + 8 * i);
      ps->dir_size[i] = get32 (d + opt + dirs + 8 * i + 4);
    }

  sec = opt + opt_size;
  if (!in_file (img, sec, ps->n_sections * SECTION_HEADER_SIZE))
    return fail (ps->err, "the section table is truncated");
  /* The headers include the section table, whatever SizeOfHeaders says.  */
  ps->headers_end = sec + ps->n_sections * SECTION_HEADER_SIZE;
  if (size_of_headers > ps->headers_end)
    ps->headers_end = size_of_headers;
  for (i = 0; i < ps->n_sections; i++)
    {
      const unsigned char *h = d + sec + SECTION_HEADER_SIZE * i;
      struct section *s = &ps->sections[i];
      uint32_t vsize = get32 (h + 8), raw = get32 (h + 16);
      size_t extent;

      memcpy (s->name, h, 8);
      s->name[8] = 0;
      s->va = get32 (h + 12);
      s->span = vsize ? vsize : raw;
      s->ptr = get32 (h + 20);
      /* The PE format requires the offset of data to be a multiple of the
         alignment; a loader that rounds it down would read other bytes than
         dllpath does.  A section with no data
         has no offset to read.  */
      if (raw != 0 && s->ptr % file_align != 0)
        return fail (ps->err, "section %lu has data at file offset 0x%lx, "
                     "which is not a multiple of the file alignment 0x%lx",
                     (unsigned long) i, (unsigned long) s->ptr,
                     (unsigned long) file_align);
      extent = vsize && vsize < raw ? vsize : raw;
      /* Raw data past the end of the file is none.  */
      if (s->ptr > img->size)
        extent = 0;
      else if (extent > img->size - s->ptr)
        extent = img->size - s->ptr;
      s->extent = (uint32_t) extent;
      s->raw_len = (uint32_t) (s->ptr > img->size ? 0
                               : raw > img->size - s->ptr ? img->size - s->ptr
                                                          : raw);
    }

  img->is_signed = ps->dir_size[DIR_SECURITY] != 0;
  return check_section_order (ps);
}

static const char *
kind_name (enum dllpath_kind kind)
{
  return kind == DLLPATH_STATIC ? "static" : "delayed";
}

static int
add_import (struct parser *ps, enum dllpath_kind kind, uint32_t desc_rva,
            size_t desc_off, uint32_t name_rva)
{
  struct dllpath_image *img = ps->img;
  struct dllpath_import *imp;
  size_t off = 0, room = 0;
  long len = NAME_MALFORMED;

  if (rva_to_off (ps, name_rva, 1, &off, &room) == 0)
    len = name_length (img->data + off, room);
  if (len == NAME_UNENDED && room > MAX_SLOT_SIZE)
    return fail (ps->err, "the %s import descriptor at 0x%lx names a DLL "
                 "whose name does not end within %d bytes",
                 kind_name (kind), (unsigned long) desc_rva, MAX_SLOT_SIZE);
  if (len < 0)
    return fail (ps->err, "the %s import descriptor at 0x%lx names no "
                 "readable DLL name",
                 kind_name (kind), (unsigned long) desc_rva);

  if (img->n_imports == ps->capacity)
    {
      struct dllpath_import *grown;
      size_t capacity;

      if (ps->capacity > SIZE_MAX / 2)
        return fail (ps->err, "out of memory");
      capacity = ps->capacity ? 2 * ps->capacity : INITIAL_IMPORT_CAPACITY;
      if (capacity > SIZE_MAX / sizeof *grown)
        return fail (ps->err, "out of memory");
      grown = realloc (img->imports, capacity * sizeof *grown);
      if (!grown)
        return fail (ps->err, "out of memory");
      img->imports = grown;
      ps->capacity = capacity;
    }
  imp = &img->imports[img->n_imports++];
  memset (imp, 0, sizeof *imp);
  imp->kind = kind;
  imp->desc_rva = desc_rva;
  imp->desc_off = desc_off;
  imp->name_rva = name_rva;
  imp->name_off = off;
  return 0;
}

static int
parse_imports (struct parser *ps)
{
  const unsigned char *d = ps->img->data;
  uint32_t rva = ps->dir_rva[DIR_IMPORT];
  size_t off;
  uint32_t i;

  if (rva == 0)
    return 0;
  for (i = 0;; i++)
    {
      uint32_t desc = rva + IMPORT_DESC_SIZE * i, name, first_thunk;

      if (i == DLLPATH_MAX_DESCRIPTORS || desc < rva)
        return fail (ps->err, "the import table has no end");
      if (rva_to_off (ps, desc, IMPORT_DESC_SIZE, &off, NULL) != 0)
        return fail (ps->err, "the import table runs out of its section");
      name = get32 (d + off + 12);
      first_thunk = get32 (d + off + 16);
      /* The loader ends the table at the first descriptor with no name or no
         FirstThunk, not only at one that is all zero, so dllpath reads the
         descriptors the loader resolves and no others.  */
      if (name == 0 || first_thunk == 0)
        {
          ps->n_static = ps->img->n_imports;
          ps->table_end_off[DLLPATH_STATIC] = off;
          ps->has_table[DLLPATH_STATIC] = 1;
          return 0;
        }
      if (add_import (ps, DLLPATH_STATIC, desc, off, name) != 0)
        return -1;
    }
}

static int
parse_delay_imports (struct parser *ps)
{
  const struct dllpath_image *img = ps->img;
  const unsigned char *d = img->data;
  uint32_t rva = ps->dir_rva[DIR_DELAY_IMPORT];
  size_t off;
  uint32_t i;

  if (rva == 0)
    return 0;
  for (i = 0;; i++)
    {
      uint32_t desc = rva + DELAY_DESC_SIZE * i, attrs, name;

      if (i == DLLPATH_MAX_DESCRIPTORS || desc < rva)
        return fail (ps->err, "the delay import table has no end");
      if (rva_to_off (ps, desc, DELAY_DESC_SIZE, &off, NULL) != 0)
        return fail (ps->err,
                     "the delay import table runs out of its section");
      attrs = get32 (d + off);
      name = get32 (d + off + 4);
      if (name == 0)
        {
          ps->table_end_off[DLLPATH_DELAYED] = off;
          ps->has_table[DLLPATH_DELAYED] = 1;
          return 0;
        }
      /* Without the RVA attribute, a 32-bit image's descriptor holds
         virtual addresses.  */
      if (!(attrs & 1) && !img->pe32plus)
        {
          if (name < img->image_base)
            return fail (ps->err, "the delayed import descriptor at 0x%lx "
                         "names an address below the image base",
                         (unsigned long) desc);
          name = (uint32_t) (name - img->image_base);
        }
      if (add_import (ps, DLLPATH_DELAYED, desc, off, name) != 0)
        return -1;
    }
}

/* The import of KIND whose descriptor is at DESC_RVA, or NULL.  The
   descriptors of a table follow one another from the table's address, so an
   import is found by its position, not by searching for it.  */
static struct dllpath_import *
find_import (const struct parser *ps, enum dllpath_kind kind,
             uint32_t desc_rva)
{
  int is_static = kind == DLLPATH_STATIC;
  uint32_t table = ps->dir_rva[is_static ? DIR_IMPORT : DIR_DELAY_IMPORT];
  size_t stride = is_static ? IMPORT_DESC_SIZE : DELAY_DESC_SIZE;
  size_t first = is_static ? 0 : ps->n_static;
  size_t count = is_static ? ps->n_static : ps->img->n_imports - ps->n_static;
  uint32_t delta;

  if (table == 0 || desc_rva < table)
    return NULL;
  delta = desc_rva - table;
  if (delta % stride != 0 || delta / stride >= count)
    return NULL;
  return &ps->img->imports[first + delta / stride];
}

/* Attach each of the N entries of the .dllpath section, which holds LEN
   bytes at P, to its descriptor's import: record the name the DLL was linked
   as, and check that the slot is where the descriptor's name is.  What the
   slots hold is checked later.  */
static int
read_entries (struct parser *ps, const unsigned char *p, size_t len,
              uint32_t n_static, size_t n)
{
  struct dllpath_image *img = ps->img;
  size_t i, names = 16 + 8 * n;

  for (i = 0; i < n; i++)
    {
      enum dllpath_kind kind = i < n_static ? DLLPATH_STATIC : DLLPATH_DELAYED;
      uint32_t slot_rva = get32 (p + 16 + 8 * i);
      uint32_t desc_rva = get32 (p + 16 + 8 * i + 4);
      struct dllpath_import *imp;
      long name_len;

      name_len = names < len ? name_length (p + names, len - names) : -1;
      if (name_len < 0)
        return fail (ps->err, "the .dllpath section's name of entry %lu is "
                     "missing or malformed", (unsigned long) i);

      imp = find_import (ps, kind, desc_rva);
      if (!imp)
        return fail (ps->err, "the .dllpath section records a %s import "
                     "descriptor at 0x%lx, which the %s import table does "
                     "not have", kind_name (kind), (unsigned long) desc_rva,
                     kind_name (kind));
      if (imp->slotted)
        return fail (ps->err, "the .dllpath section records the %s import "
                     "descriptor at 0x%lx twice", kind_name (kind),
                     (unsigned long) desc_rva);
      if (imp->name_rva != slot_rva)
        return fail (ps->err, "the .dllpath section puts the slot of the %s "
                     "import descriptor at 0x%lx at 0x%lx, but the "
                     "descriptor names 0x%lx", kind_name (kind),
                     (unsigned long) desc_rva, (unsigned long) slot_rva,
                     (unsigned long) imp->name_rva);
      if (rva_to_off (ps, slot_rva, img->slot_size, NULL, NULL) != 0)
        return fail (ps->err, "the slot at 0x%lx does not fit in its "
                     "section", (unsigned long) slot_rva);

      imp->original = malloc ((size_t) name_len + 1);
      if (!imp->original)
        return fail (ps->err, "out of memory");
      memcpy (imp->original, p + names, (size_t) name_len + 1);
      names += (size_t) name_len + 1;
      imp->slotted = 1;
    }
  return 0;
}

/* A range of the file: a slot, or a part of the file that no slot may lie
   over.  */
struct extent
{
  size_t off;
  size_t end;
  const struct dllpath_import *slot; /* whose slot this is, or NULL */
  const char *what;                  /* what a range that is no slot holds */
};

static int
compare_extents (const void *a, const void *b)
{
  const struct extent *x = (const struct extent *) a;
  const struct extent *y = (const struct extent *) b;

  return (x->off > y->off) - (x->off < y->off);
}

/* Append the LEN bytes at OFF, which hold WHAT or are the slot of SLOT, to
   the N extents of LIST.  Bytes that are none touch nothing.  */
static void
add_extent (struct extent *list, size_t *n, size_t off, size_t len,
            const struct dllpath_import *slot, const char *what)
{
  if (len == 0)
    return;
  list[*n].off = off;
  list[*n].end = off + len;
  list[*n].slot = slot;
  list[*n].what = what;
  (*n)++;
}

static const char *
table_name (enum dllpath_kind kind)
{
  return kind == DLLPATH_STATIC ? "the import table"
                                : "the delay import table";
}

/* Check that no two slots share a byte, so that writing one never changes
   another, and that no slot lies over the headers, the raw data of the
   .dllpath section or a table of import descriptors, terminator included.
   What a slot holds does not tell: its zeros can lie over any other zeros,
   and a write there would end a table early, or destroy the name that a
   revert writes back.  These are the parts of the file whose meaning dllpath
   reads, so they are the parts it protects.  */
static int
check_slot_placement (struct parser *ps, const struct section *dllpath)
{
  const struct dllpath_image *img = ps->img;
  const struct extent *latest_slot = NULL, *latest_part = NULL;
  struct extent *list;
  size_t i, n = 0;
  int kind, rc = 0;

  /* A slot and a descriptor for each import, and four other parts.  */
  if (img->n_imports > (SIZE_MAX / sizeof *list - 4) / 2)
    return fail (ps->err, "out of memory");
  list = malloc ((2 * img->n_imports + 4) * sizeof *list);
  if (!list)
    return fail (ps->err, "out of memory");
  add_extent (list, &n, 0, ps->headers_end, NULL, "the headers");
  add_extent (list, &n, dllpath->ptr, dllpath->raw_len, NULL,
              "the .dllpath section");
  for (kind = DLLPATH_STATIC; kind <= DLLPATH_DELAYED; kind++)
    if (ps->has_table[kind])
      add_extent (list, &n, ps->table_end_off[kind],
                  kind == DLLPATH_STATIC ? IMPORT_DESC_SIZE : DELAY_DESC_SIZE,
                  NULL, table_name ((enum dllpath_kind) kind));
  for (i = 0; i < img->n_imports; i++)
    {
      const struct dllpath_import *imp = &img->imports[i];

      add_extent (list, &n, imp->desc_off,
                  imp->kind == DLLPATH_STATIC ? IMPORT_DESC_SIZE
                                              : DELAY_DESC_SIZE,
                  NULL, table_name (imp->kind));
      add_extent (list, &n, imp->name_off, img->slot_size, imp, NULL);
    }
  qsort (list, n, sizeof *list, compare_extents);

  /* In order of offset, an extent that starts before the latest end among
     those before it of the other kind, or of its own for a slot, shares a
     byte with that one.  */
  for (i = 0; i < n && rc == 0; i++)
    {
      const struct extent *e = &list[i];

      if (e->slot && latest_slot && e->off < latest_slot->end)
        rc = fail (ps->err, "the slots of %s and %s overlap",
                   latest_slot->slot->original, e->slot->original);
      else if (e->slot && latest_part && e->off < latest_part->end)
        rc = fail (ps->err, "the slot of %s overlaps %s", e->slot->original,
                   latest_part->what);
      else if (!e->slot && latest_slot && e->off < latest_slot->end)
        rc = fail (ps->err, "the slot of %s overlaps %s",
                   latest_slot->slot->original, e->what);
      if (e->slot && (!latest_slot || e->end > latest_slot->end))
        latest_slot = e;
      if (!e->slot && (!latest_part || e->end > latest_part->end))
        latest_part = e;
    }
  free (list);
  return rc;
}

/* Check what each slot holds: a name that ends inside it, zeros after the
   name's NUL, and the name the .dllpath section says it was linked as or an
   absolute path ending in it.  */
static int
check_slot_contents (struct parser *ps)
{
  const struct dllpath_image *img = ps->img;
  const unsigned char *d = img->data;
  size_t i, k;

  for (i = 0; i < img->n_imports; i++)
    {
      const struct dllpath_import *imp = &img->imports[i];
      const unsigned char *slot = d + imp->name_off;
      const char *current = (const char *) slot;
      long name_len = name_length (slot, img->slot_size);

      if (name_len < 0)
        return fail (ps->err, "the slot at 0x%lx holds no name that ends "
                     "inside it", (unsigned long) imp->name_rva);
      for (k = (size_t) name_len + 1; k < img->slot_size; k++)
        if (slot[k] != 0)
          return fail (ps->err, "the slot at 0x%lx holds data after its "
                       "name", (unsigned long) imp->name_rva);
      if (ascii_casecmp (current, imp->original) != 0
          && !(is_absolute_path (current)
               && ascii_casecmp (base_name (current), imp->original) == 0))
        return fail (ps->err, "the slot at 0x%lx holds %s, but the "
                     ".dllpath section says it was linked as %s",
                     (unsigned long) imp->name_rva, current, imp->original);
    }
  return 0;
}

static int
parse_section (struct parser *ps)
{
  struct dllpath_image *img = ps->img;
  const unsigned char *d = img->data, *p;
  const struct section *s = NULL;
  uint32_t n_static, n_delayed, version;
  size_t i, len;
  int rc;

  for (i = 0; i < ps->n_sections; i++)
    if (strcmp (ps->sections[i].name, ".dllpath") == 0)
      {
        if (s)
          return fail (ps->err, "the file has two .dllpath sections");
        s = &ps->sections[i];
      }
  if (!s)
    return 0;

  len = s->extent;
  if (len < 16)
    return fail (ps->err, "the .dllpath section is truncated");
  /* The extent is zero where the section's data starts past the end of the
     file, so this pointer is formed only inside the file.  */
  p = d + s->ptr;
  version = get32 (p);
  if (version != DLLPATH_FORMAT_VERSION)
    return fail (ps->err, "the .dllpath section is format version %lu; "
                 "dllpath reads version %d",
                 (unsigned long) version, DLLPATH_FORMAT_VERSION);
  img->has_section = 1;
  img->slot_size = get32 (p + 4);
  n_static = get32 (p + 8);
  n_delayed = get32 (p + 12);
  if (img->slot_size < 2 || img->slot_size > MAX_SLOT_SIZE)
    return fail (ps->err, "the .dllpath section gives a slot size of %lu",
                 (unsigned long) img->slot_size);
  if (n_static > (len - 16) / 8 || n_delayed > (len - 16) / 8 - n_static)
    return fail (ps->err, "the .dllpath section is truncated");

  rc = read_entries (ps, p, len, n_static, (size_t) n_static + n_delayed);
  if (rc != 0)
    return rc;
  for (i = 0; i < img->n_imports; i++)
    if (!img->imports[i].slotted)
      return fail (ps->err, "the %s import of %s has no slot in the "
                   ".dllpath section", kind_name (img->imports[i].kind),
                   (const char *) d + img->imports[i].name_off);
  rc = check_slot_placement (ps, s);
  if (rc != 0)
    return rc;
  return check_slot_contents (ps);
}

int
dllpath_parse (struct dllpath_image *img, unsigned char *data, size_t size,
               char *err)
{
  struct parser ps;
  int rc;

  memset (img, 0, sizeof *img);
  memset (&ps, 0, sizeof ps);
  img->data = data;
  img->size = size;
  ps.img = img;
  ps.err = err;
  err[0] = 0;

  rc = parse_headers (&ps);
  if (rc == 0)
    rc = parse_imports (&ps);
  if (rc == 0)
    rc = parse_delay_imports (&ps);
  if (rc == 0)
    rc = parse_section (&ps);
  if (rc != 0)
    dllpath_free (img);
  return rc;
}

void
dllpath_free (struct dllpath_image *img)
{
  size_t i;

  for (i = 0; i < img->n_imports; i++)
    free (img->imports[i].original);
  free (img->imports);
  img->imports = NULL;
  img->n_imports = 0;
}

const char *
dllpath_current (const struct dllpath_image *img,
                 const struct dllpath_import *imp)
{
  return (const char *) img->data + imp->name_off;
}

/* The slots of the imports linked as NAME, which a write may change: their
   number, or -1 with a message in ERR.  */
static int
writable_slots (const struct dllpath_image *img, const char *name, char *err)
{
  size_t i;
  int count = 0, unslotted = 0;

  for (i = 0; i < img->n_imports; i++)
    {
      const struct dllpath_import *imp = &img->imports[i];
      const char *linked = imp->slotted ? imp->original
                                        : dllpath_current (img, imp);

      if (ascii_casecmp (linked, name) != 0)
        continue;
      if (!imp->slotted)
        {
          unslotted = 1;
          continue;
        }
      count++;
    }
  if (count == 0)
    {
      /* A file with a .dllpath section has a slot for every import, so an
         import without one means the file has no section.  */
      if (unslotted)
        return fail (err, "imports %s, but the file has no .dllpath section, "
                     "so the name has no room for a path", name);
      return fail (err, "imports no DLL named %s", name);
    }
  if (img->is_signed)
    return fail (err, "the file is signed; sign it after dllpath has "
                 "written its paths");
  return count;
}

/* Write TEXT into the slot of each import linked as NAME, or the name it
   was linked as where TEXT is NULL.  */
static void
fill_slots (struct dllpath_image *img, const char *name, const char *text)
{
  size_t i;

  for (i = 0; i < img->n_imports; i++)
    {
      const struct dllpath_import *imp = &img->imports[i];
      const char *t = text ? text : imp->original;

      if (!imp->slotted || ascii_casecmp (imp->original, name) != 0)
        continue;
      INVARIANT (in_file (img, imp->name_off, img->slot_size));
      INVARIANT (strlen (t) < img->slot_size);
      memset (img->data + imp->name_off, 0, img->slot_size);
      memcpy (img->data + imp->name_off, t, strlen (t));
    }
}

int
dllpath_replace (struct dllpath_image *img, const char *name,
                 const char *path, char *err)
{
  /* Zeroed, so that the checks of the path, which read up to three
     characters past its prefix, read only bytes that have a value; Clang's
     analyzer cannot see that they stop at the NUL.  */
  char buf[DLLPATH_LOADER_LIMIT] = { 0 };
  const char *fault;
  size_t len, i;
  int count;

  err[0] = 0;
  len = strlen (path);
  if (len + 1 > DLLPATH_LOADER_LIMIT)
    return fail (err, "%.*s%s is %lu bytes with its NUL, past the loader's "
                 "limit of %d; a shorter derivation name makes it fit",
                 PATH_SHOWN, path, len > PATH_SHOWN ? "..." : "",
                 (unsigned long) (len + 1), DLLPATH_LOADER_LIMIT);
  for (i = 0; i <= len; i++)
    buf[i] = path[i] == '/' ? '\\' : path[i];

  if (has_long_path_prefix (buf))
    return fail (err, "%s starts with the \\\\?\\ prefix, which dllpath does "
                 "not write: no path within the loader's limit needs it", buf);
  if (!is_absolute_path (buf))
    return fail (err, "%s is not an absolute path with a drive letter; "
                 "Windows would resolve it against the current directory, "
                 "not the program's", buf);
  if (!is_ascii (buf))
    return fail (err, "%s is not plain ASCII; the loader reads an import "
                 "name in the process's code page, and store paths are "
                 "ASCII", buf);
  if (!is_valid_path (buf))
    return fail (err, "%s holds a character Windows does not allow in a "
                 "path", buf);
  fault = component_fault (buf);
  if (fault)
    return fail (err, "%s %s", buf, fault);
  if (ascii_casecmp (base_name (buf), name) != 0)
    return fail (err, "%s does not end in %s", buf, name);

  count = writable_slots (img, name, err);
  if (count < 0)
    return -1;
  if (len + 1 > img->slot_size)
    return fail (err, "%s is %lu bytes with its NUL and does not fit its "
                 "slot of %lu; a shorter derivation name makes it fit",
                 buf, (unsigned long) (len + 1),
                 (unsigned long) img->slot_size);
  fill_slots (img, name, buf);
  return count;
}

int
dllpath_revert (struct dllpath_image *img, const char *name, char *err)
{
  int count;

  err[0] = 0;
  count = writable_slots (img, name, err);
  if (count < 0)
    return -1;
  fill_slots (img, name, NULL);
  return count;
}

/* The byte at I as the checksum counts it: the four bytes of the checksum
   field, wherever they lie, count as zero.  The field is not always aligned
   to a 16-bit word, so the words are made up byte by byte.  */
static uint32_t
checksum_byte (const unsigned char *data, size_t i, size_t field)
{
  return i >= field && i - field < 4 ? 0 : data[i];
}

uint32_t
dllpath_checksum (const unsigned char *data, size_t size, size_t checksum_off)
{
  uint64_t sum = 0;
  size_t i;

  for (i = 0; i < size; i += 2)
    {
      uint32_t word = checksum_byte (data, i, checksum_off);

      if (i + 1 < size)
        word |= checksum_byte (data, i + 1, checksum_off) << 8;
      sum += word;
      sum = (sum & 0xffff) + (sum >> 16);
    }
  sum = (sum & 0xffff) + (sum >> 16);
  return (uint32_t) (sum + size);
}

void
dllpath_finish (struct dllpath_image *img)
{
  if (!in_file (img, img->checksum_off, 4)
      || get32 (img->data + img->checksum_off) == 0)
    return;
  put32 (img->data + img->checksum_off,
         dllpath_checksum (img->data, img->size, img->checksum_off));
}
