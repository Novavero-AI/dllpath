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

/* A bound on descriptors per table, far past any real image, so a corrupt
   table without a terminator ends.  */
#define MAX_DESCRIPTORS 65536

#define MAX_SLOT_SIZE 65536

struct section
{
  uint32_t va;
  uint32_t extent; /* the bytes that come from the file */
  size_t ptr;
  char name[9];
};

struct parser
{
  struct dllpath_image *img;
  struct section *sections;
  size_t n_sections;
  uint32_t dir_rva[16];
  uint32_t dir_size[16];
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

/* The file offset of LEN bytes at RVA, all inside one section's raw data.
   Return 0, or -1.  */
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

/* The path PATH, with backslashes, names after any \\?\ prefix: P.  */
static const char *
skip_prefix (const char *path)
{
  return strncmp (path, "\\\\?\\", 4) == 0 ? path + 4 : path;
}

/* Whether PATH, with backslashes, is absolute: a drive letter, a colon and
   a backslash, after any \\?\ prefix.  A path without them resolves against
   the process's current directory or drive, not the program's, so the DLL
   it loads depends on where the program is started from.  */
static int
is_absolute_path (const char *path)
{
  const char *p = skip_prefix (path);

  return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))
         && p[1] == ':' && p[2] == '\\';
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

/* The length of the name at OFF, which must end within ROOM bytes and hold
   no control character.  Return it, or -1.  */
static long
name_length (const unsigned char *p, size_t room)
{
  size_t i;

  for (i = 0; i < room; i++)
    {
      if (p[i] == 0)
        return i == 0 ? -1 : (long) i;
      if (p[i] < 0x20 || p[i] == 0x7f)
        return -1;
    }
  return -1;
}

static int
parse_headers (struct parser *ps)
{
  struct dllpath_image *img = ps->img;
  const unsigned char *d = img->data;
  size_t pe, opt, dirs, sec;
  uint16_t magic, opt_size;
  uint32_t n_dirs, i;

  if (img->size < 0x40 || d[0] != 'M' || d[1] != 'Z')
    return fail (ps->err, "not a PE file: no MZ header");
  pe = get32 (d + 0x3c);
  if (!in_file (img, pe, 24) || memcmp (d + pe, "PE\0\0", 4) != 0)
    return fail (ps->err, "not a PE file: no PE signature");

  ps->n_sections = get16 (d + pe + 6);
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
  ps->sections = calloc (ps->n_sections ? ps->n_sections : 1,
                         sizeof *ps->sections);
  if (!ps->sections)
    return fail (ps->err, "out of memory");
  for (i = 0; i < ps->n_sections; i++)
    {
      const unsigned char *h = d + sec + SECTION_HEADER_SIZE * i;
      struct section *s = &ps->sections[i];
      uint32_t vsize = get32 (h + 8), raw = get32 (h + 16);
      size_t extent;

      memcpy (s->name, h, 8);
      s->name[8] = 0;
      s->va = get32 (h + 12);
      s->ptr = get32 (h + 20);
      extent = vsize && vsize < raw ? vsize : raw;
      /* Raw data past the end of the file is none.  */
      if (s->ptr > img->size)
        extent = 0;
      else if (extent > img->size - s->ptr)
        extent = img->size - s->ptr;
      s->extent = (uint32_t) extent;
    }

  img->is_signed = ps->dir_size[DIR_SECURITY] != 0;
  return 0;
}

static int
add_import (struct parser *ps, enum dllpath_kind kind, uint32_t desc_rva,
            uint32_t name_rva)
{
  struct dllpath_image *img = ps->img;
  struct dllpath_import *imp, *grown;
  size_t off, room;

  if (rva_to_off (ps, name_rva, 1, &off, &room) != 0
      || name_length (img->data + off, room) < 0)
    return fail (ps->err, "the %s import descriptor at 0x%lx names no "
                 "readable DLL name",
                 kind == DLLPATH_STATIC ? "static" : "delayed",
                 (unsigned long) desc_rva);

  grown = realloc (img->imports, (img->n_imports + 1) * sizeof *grown);
  if (!grown)
    return fail (ps->err, "out of memory");
  img->imports = grown;
  imp = &img->imports[img->n_imports++];
  memset (imp, 0, sizeof *imp);
  imp->kind = kind;
  imp->desc_rva = desc_rva;
  imp->name_rva = name_rva;
  imp->name_off = off;
  imp->name_room = room;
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
      uint32_t desc = rva + IMPORT_DESC_SIZE * i, name, ilt, iat;

      if (i == MAX_DESCRIPTORS || desc < rva)
        return fail (ps->err, "the import table has no end");
      if (rva_to_off (ps, desc, IMPORT_DESC_SIZE, &off, NULL) != 0)
        return fail (ps->err, "the import table runs out of its section");
      ilt = get32 (d + off);
      name = get32 (d + off + 12);
      iat = get32 (d + off + 16);
      if (name == 0 && ilt == 0 && iat == 0)
        return 0;
      if (add_import (ps, DLLPATH_STATIC, desc, name) != 0)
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

      if (i == MAX_DESCRIPTORS || desc < rva)
        return fail (ps->err, "the delay import table has no end");
      if (rva_to_off (ps, desc, DELAY_DESC_SIZE, &off, NULL) != 0)
        return fail (ps->err,
                     "the delay import table runs out of its section");
      attrs = get32 (d + off);
      name = get32 (d + off + 4);
      if (name == 0)
        return 0;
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
      if (add_import (ps, DLLPATH_DELAYED, desc, name) != 0)
        return -1;
    }
}

static const char *
kind_name (enum dllpath_kind kind)
{
  return kind == DLLPATH_STATIC ? "static" : "delayed";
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
  size_t i, j, names = 16 + 8 * n;

  for (i = 0; i < n; i++)
    {
      enum dllpath_kind kind = i < n_static ? DLLPATH_STATIC : DLLPATH_DELAYED;
      uint32_t slot_rva = get32 (p + 16 + 8 * i);
      uint32_t desc_rva = get32 (p + 16 + 8 * i + 4);
      struct dllpath_import *imp = NULL;
      long name_len;
      size_t slot_off;

      name_len = names < len ? name_length (p + names, len - names) : -1;
      if (name_len < 0)
        return fail (ps->err, "the .dllpath section's name of entry %lu is "
                     "missing or malformed", (unsigned long) i);

      for (j = 0; j < img->n_imports; j++)
        if (img->imports[j].kind == kind
            && img->imports[j].desc_rva == desc_rva)
          imp = &img->imports[j];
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
      if (rva_to_off (ps, slot_rva, img->slot_size, &slot_off, NULL) != 0)
        return fail (ps->err, "the slot at 0x%lx does not fit in its "
                     "section", (unsigned long) slot_rva);
      /* The descriptor's name was read at the first section holding its
         first byte, and the slot is where the first section holding all of
         it puts it.  Sections that overlap can disagree, and a write at the
         name's offset would then leave the slot's section.  */
      if (slot_off != imp->name_off)
        return fail (ps->err, "the slot at 0x%lx is not where the descriptor "
                     "reads its name: two sections overlap there",
                     (unsigned long) slot_rva);

      imp->original = malloc ((size_t) name_len + 1);
      if (!imp->original)
        return fail (ps->err, "out of memory");
      memcpy (imp->original, p + names, (size_t) name_len + 1);
      names += (size_t) name_len + 1;
      imp->slotted = 1;
      imp->name_room = img->slot_size;
    }
  return 0;
}

static int
compare_slot_offsets (const void *a, const void *b)
{
  const struct dllpath_import *x = *(const struct dllpath_import *const *) a;
  const struct dllpath_import *y = *(const struct dllpath_import *const *) b;

  return (x->name_off > y->name_off) - (x->name_off < y->name_off);
}

/* Check that no two slots share a byte, so that writing one never changes
   another.  */
static int
check_slot_overlap (struct parser *ps)
{
  const struct dllpath_image *img = ps->img;
  const struct dllpath_import **order;
  size_t i;
  int rc = 0;

  if (img->n_imports < 2)
    return 0;
  if (img->n_imports > SIZE_MAX / sizeof *order)
    return fail (ps->err, "out of memory");
  order = malloc (img->n_imports * sizeof *order);
  if (!order)
    return fail (ps->err, "out of memory");
  for (i = 0; i < img->n_imports; i++)
    order[i] = &img->imports[i];
  qsort (order, img->n_imports, sizeof *order, compare_slot_offsets);
  for (i = 1; i < img->n_imports && rc == 0; i++)
    if (order[i]->name_off - order[i - 1]->name_off < img->slot_size)
      rc = fail (ps->err, "the slots of %s and %s overlap",
                 order[i - 1]->original, order[i]->original);
  free (order);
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
  rc = check_slot_overlap (ps);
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
  free (ps.sections);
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
      if (unslotted)
        return fail (err, "imports %s, but %s", name,
                     img->has_section ? "with no slot"
                                      : "the file has no .dllpath section, "
                                        "so the name has no room for a path");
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
  char buf[MAX_SLOT_SIZE + 1] = { 0 };
  size_t len, i;
  int count;

  err[0] = 0;
  len = strlen (path);
  if (len > MAX_SLOT_SIZE)
    return fail (err, "the path for %s is too long", name);
  for (i = 0; i <= len; i++)
    buf[i] = path[i] == '/' ? '\\' : path[i];

  if (!is_absolute_path (buf))
    return fail (err, "%s is not an absolute path with a drive letter; "
                 "Windows would resolve it against the current directory, "
                 "not the program's", buf);
  if (!is_valid_path (buf))
    return fail (err, "%s holds a character Windows does not allow in a "
                 "path", buf);
  if (ascii_casecmp (base_name (buf), name) != 0)
    return fail (err, "%s does not end in %s", buf, name);
  if (len + 1 > DLLPATH_LOADER_LIMIT)
    return fail (err, "%s is %lu bytes with its NUL, past the loader's "
                 "limit of %d; a shorter derivation name makes it fit",
                 buf, (unsigned long) (len + 1), DLLPATH_LOADER_LIMIT);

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

uint32_t
dllpath_checksum (const unsigned char *data, size_t size, size_t checksum_off)
{
  uint64_t sum = 0;
  size_t i;

  for (i = 0; i < size; i += 2)
    {
      uint32_t word;

      if (i >= checksum_off && i < checksum_off + 4)
        continue;
      word = data[i];
      if (i + 1 < size)
        word |= (uint32_t) data[i + 1] << 8;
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
