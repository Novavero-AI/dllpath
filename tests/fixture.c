/* Build PE images for the tests.  fixture.h says what they hold.

   SPDX-License-Identifier: Apache-2.0 */

#include "fixture.h"
#include "../src/pe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_ALIGN 0x200
#define SECTION_ALIGN 0x1000
#define HEADERS_SIZE 0x400
#define IDATA_RVA 0x1000
/* Room for the one table that has no end, DLLPATH_MAX_DESCRIPTORS of 20
   bytes, and for a name longer than dllpath reads, with the names after
   them.  */
#define IDATA_CAPACITY 0x40000
#define SECTION_HEADER_SIZE 40

#define CERT_SIZE 16

/* The base a 32-bit fixture image is linked at.  */
#define PE32_IMAGE_BASE 0x400000u

/* A file offset no fixture reaches, which is a multiple of FILE_ALIGN, and an
   address that is in no section.  */
#define PTR_PAST_THE_END 0x7ffffe00u
#define PAST_THE_END 0x7ffffff0u

/* Where FAULT_SECTIONS_DESCEND and FAULT_SECTIONS_OVERLAP put the .dllpath
   section: below .idata, and inside it.  */
#define DESCENDING_VA (IDATA_RVA / 2)
#define OVERLAPPING_VA (IDATA_RVA + 0x10)

#define IMPORT_DESC_SIZE 20
#define DELAY_DESC_SIZE 32

/* The .dllpath section's size where FAULT_SECTION_SHORT cuts it, less than
   its header.  */
#define SHORT_SECTION_SIZE 10

/* The length of the name of FAULT_NAME_TOO_LONG: more than any slot holds.  */
#define LONG_NAME_LENGTH 70000

/* A count of entries no section holds.  */
#define TOO_MANY_ENTRIES 0x10000000u

struct header
{
  const char *name;
  uint32_t vsize, va, raw, ptr, flags;
};

struct area
{
  unsigned char *p;
  size_t used;
};

void *
xmalloc (size_t size)
{
  void *p = malloc (size);

  if (!p)
    {
      fputs ("out of memory\n", stderr);
      abort ();
    }
  return p;
}

void *
xcalloc (size_t count, size_t size)
{
  void *p = calloc (count, size);

  if (!p)
    {
      fputs ("out of memory\n", stderr);
      abort ();
    }
  return p;
}

static void
put16 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char) v;
  p[1] = (unsigned char) (v >> 8);
}

static void
put32 (unsigned char *p, uint32_t v)
{
  put16 (p, v);
  put16 (p + 2, v >> 16);
}

static void
put64 (unsigned char *p, uint64_t v)
{
  put32 (p, (uint32_t) v);
  put32 (p + 4, (uint32_t) (v >> 32));
}

static size_t
align (size_t v, size_t a)
{
  return (v + a - 1) / a * a;
}

/* LEN zeroed bytes at the end of the area, which has room for no more than
   IDATA_CAPACITY; return their offset.  */
static size_t
extend (struct area *a, size_t len)
{
  size_t off = a->used;

  if (len > IDATA_CAPACITY - off)
    {
      fputs ("fixture: an area outgrew IDATA_CAPACITY\n", stderr);
      abort ();
    }
  a->used = off + len;
  return off;
}

/* LEN zeroed bytes of the area, aligned to 8; return their offset.  */
static size_t
take (struct area *a, size_t len)
{
  a->used = align (a->used, 8);
  return extend (a, len);
}

/* Move the NAME at FROM in the area to TO, where its slot then starts.  */
static void
move_name (struct area *a, size_t from, size_t to, const char *name)
{
  memset (a->p + from, 0, strlen (name) + 1);
  memcpy (a->p + to, name, strlen (name));
}

/* The import the entry at POSITION in the .dllpath section describes: the
   one at POSITION, or the last of its group, the second last, and so on.  */
static size_t
entry_import (const struct fixture *fx, size_t position)
{
  int in_statics = position < fx->n_statics;
  size_t first = in_statics ? 0 : fx->n_statics;
  size_t count = in_statics ? fx->n_statics : fx->n_delayed;

  return fx->reverse_entries ? first + count - 1 - (position - first)
                             : position;
}

static void
put_pointer (const struct fixture *fx, unsigned char *p, uint32_t rva)
{
  if (fx->pe32)
    put32 (p, rva);
  else
    put64 (p, rva);
}

static void
put_header (unsigned char *p, const struct header *h)
{
  memcpy (p, h->name, strlen (h->name));
  put32 (p + 8, h->vsize);
  put32 (p + 12, h->va);
  put32 (p + 16, h->raw);
  put32 (p + 20, h->ptr);
  put32 (p + 36, h->flags);
}

unsigned char *
fixture_build (const struct fixture *fx, size_t *size)
{
  uint32_t slot_size = fx->slot_size ? fx->slot_size : 301;
  size_t ptr_size = fx->pe32 ? 4 : 8;
  size_t n = fx->n_statics + fx->n_delayed;
  uint32_t *slot_rva = xcalloc (n + 1, sizeof *slot_rva);
  uint32_t *desc_rva = xcalloc (n + 1, sizeof *desc_rva);
  struct area idata, sect, tail;
  struct header headers[5];
  unsigned char *file, *opt;
  size_t desc_off = 0, ddesc_off = 0, last_name_end = 0, k, position, entry;
  size_t idata_raw, sect_raw, tail_off, file_size, cert_off;
  size_t table_off = 0, n_headers = 0, h;
  size_t n_table = fx->fault == FAULT_NO_TERMINATOR
                     ? DLLPATH_MAX_DESCRIPTORS
                     : fx->n_statics + 1;
  uint32_t sect_rva, image_end, table_rva = 0, n_entries_static;
  int static_runs_out = fx->fault == FAULT_STATIC_TABLE_RUNS_OUT;
  int delay_runs_out = fx->fault == FAULT_DELAY_TABLE_RUNS_OUT;
  size_t opt_size = fx->pe32 ? 96 + 16 * 8 : 112 + 16 * 8;
  size_t pe = fx->pe_offset ? fx->pe_offset : 0x80, sec;

  idata.p = xcalloc (1, IDATA_CAPACITY);
  idata.used = 0;
  sect.p = xcalloc (1, IDATA_CAPACITY);
  sect.used = 0;
  tail.p = xcalloc (1, IDATA_CAPACITY);
  tail.used = 0;

  if (fx->n_statics)
    desc_off = take (&idata, IMPORT_DESC_SIZE * n_table);
  if (fx->n_delayed)
    ddesc_off = take (&idata, DELAY_DESC_SIZE * (fx->n_delayed + 1));

  for (k = 0; k < n; k++)
    {
      int delayed = k >= fx->n_statics;
      const char *name = delayed ? fx->delayed[k - fx->n_statics]
                                 : fx->statics[k];
      size_t name_size = fx->with_section ? slot_size : strlen (name) + 1;
      size_t name_off, hint_off, ilt_off, iat_off;

      if (fx->fault == FAULT_NAME_TOO_LONG && k == 0)
        name_size = LONG_NAME_LENGTH + 1;
      name_off = take (&idata, name_size);
      last_name_end = name_off + strlen (name) + 1;
      memcpy (idata.p + name_off, name, strlen (name));
      if (fx->fault == FAULT_UNTERMINATED && k == 0)
        memset (idata.p + name_off, 'a', name_size);
      if (fx->fault == FAULT_NAME_TOO_LONG && k == 0)
        memset (idata.p + name_off, 'a', LONG_NAME_LENGTH);
      if (fx->fault == FAULT_PADDING_DIRTY && k == 0)
        idata.p[name_off + 100] = 'x';
      hint_off = take (&idata, 2 + 8);
      memcpy (idata.p + hint_off + 2, "func", 4);
      ilt_off = take (&idata, 2 * ptr_size);
      iat_off = take (&idata, 2 * ptr_size);
      put_pointer (fx, idata.p + ilt_off, (uint32_t) (IDATA_RVA + hint_off));
      put_pointer (fx, idata.p + iat_off, (uint32_t) (IDATA_RVA + hint_off));
      slot_rva[k] = (uint32_t) (IDATA_RVA + name_off);

      if (!delayed)
        {
          unsigned char *d = idata.p + desc_off + IMPORT_DESC_SIZE * k;

          desc_rva[k] = (uint32_t) (IDATA_RVA + desc_off + IMPORT_DESC_SIZE * k);
          put32 (d, (uint32_t) (IDATA_RVA + ilt_off));
          if (fx->fault == FAULT_SLOTS_OVERLAP && k == 1)
            slot_rva[k] = slot_rva[0] + 2;
          put32 (d + 12, slot_rva[k]);
          put32 (d + 16, fx->fault == FAULT_FIRST_THUNK_ZERO && k == 1
                           ? 0
                           : (uint32_t) (IDATA_RVA + iat_off));
        }
      else
        {
          size_t j = k - fx->n_statics;
          unsigned char *d = idata.p + ddesc_off + DELAY_DESC_SIZE * j;
          size_t hmod_off = take (&idata, ptr_size);

          /* In the virtual address form of a 32-bit image, every address
             is an RVA plus the image base.  */
          uint32_t base = fx->delay_va && fx->pe32
                          && fx->fault != FAULT_DELAY_VA_BELOW_BASE
                            ? PE32_IMAGE_BASE
                            : 0;

          desc_rva[k] = (uint32_t) (IDATA_RVA + ddesc_off + DELAY_DESC_SIZE * j);
          put32 (d, fx->delay_va ? 0 : 1);
          put32 (d + 4, fx->fault == FAULT_DELAY_NAME_UNREADABLE
                          ? PAST_THE_END
                          : base + slot_rva[k]);
          put32 (d + 8, base + (uint32_t) (IDATA_RVA + hmod_off));
          put32 (d + 12, base + (uint32_t) (IDATA_RVA + iat_off));
          put32 (d + 16, base + (uint32_t) (IDATA_RVA + ilt_off));
        }
    }
  if (fx->fault == FAULT_TERMINATOR_NAME_ONLY)
    {
      unsigned char *end = idata.p + desc_off + IMPORT_DESC_SIZE * fx->n_statics;

      put32 (end, 1);
      put32 (end + 16, 1);
    }
  /* Every descriptor of the table is the first one, so none ends it.  */
  if (fx->fault == FAULT_NO_TERMINATOR)
    for (k = 1; k < n_table; k++)
      memcpy (idata.p + desc_off + IMPORT_DESC_SIZE * k, idata.p + desc_off,
              IMPORT_DESC_SIZE);
  /* The only import's name, and so its slot, starts inside the terminator of
     its table and leaves zero the field that ends the table: at byte 0 for
     an import descriptor, whose Name is at byte 12, and at byte 8 for a
     delay import descriptor, whose rvaDLLName is at byte 4.  */
  if (fx->fault == FAULT_SLOT_ON_TERMINATOR)
    {
      size_t end = desc_off + IMPORT_DESC_SIZE;

      move_name (&idata, slot_rva[0] - IDATA_RVA, end, fx->statics[0]);
      slot_rva[0] = (uint32_t) (IDATA_RVA + end);
      put32 (idata.p + desc_off + 12, slot_rva[0]);
    }
  if (fx->fault == FAULT_SLOT_ON_DESCRIPTOR)
    {
      size_t at = desc_off + 4;

      move_name (&idata, slot_rva[0] - IDATA_RVA, at, fx->statics[0]);
      slot_rva[0] = (uint32_t) (IDATA_RVA + at);
      put32 (idata.p + desc_off + 12, slot_rva[0]);
    }
  if (fx->fault == FAULT_SLOT_ON_DELAY_TERMINATOR)
    {
      size_t end = ddesc_off + DELAY_DESC_SIZE + 8;

      move_name (&idata, slot_rva[0] - IDATA_RVA, end, fx->delayed[0]);
      slot_rva[0] = (uint32_t) (IDATA_RVA + end);
      put32 (idata.p + ddesc_off + 4, slot_rva[0]);
    }
  /* End the section's virtual size right after the last name, so its slot
     runs past the section.  */
  if (fx->fault == FAULT_SLOT_PAST_END)
    idata.used = last_name_end;
  sect_rva = (uint32_t) (IDATA_RVA + align (idata.used ? idata.used : 1,
                                            SECTION_ALIGN));

  /* The .dllpath section's record of the only import's name, the first
     after the header and the entries, is its slot.  */
  if (fx->fault == FAULT_SLOT_ON_RECORD)
    {
      memset (idata.p + (slot_rva[0] - IDATA_RVA), 0,
              strlen (fx->statics[0]) + 1);
      slot_rva[0] = (uint32_t) (sect_rva + 16 + 8 * n);
      put32 (idata.p + desc_off + 12, slot_rva[0]);
    }

  /* The .dllpath section.  */
  n_entries_static = (uint32_t) fx->n_statics;
  if (fx->fault == FAULT_MISSING_ENTRY && n_entries_static > 0)
    n_entries_static--;
  extend (&sect, 16);
  put32 (sect.p, fx->fault == FAULT_VERSION_2 ? 2 : DLLPATH_FORMAT_VERSION);
  put32 (sect.p + 4, fx->section_slot_size ? fx->section_slot_size
                                            : slot_size);
  put32 (sect.p + 8, fx->fault == FAULT_COUNTS_TOO_BIG ? TOO_MANY_ENTRIES
                                                       : n_entries_static);
  put32 (sect.p + 12, fx->fault == FAULT_DELAYED_COUNT_TOO_BIG
                        ? TOO_MANY_ENTRIES
                        : (uint32_t) fx->n_delayed);
  for (position = 0; position < n; position++)
    {
      uint32_t s, d;

      k = entry_import (fx, position);
      s = slot_rva[k];
      d = desc_rva[k];

      if (fx->fault == FAULT_MISSING_ENTRY && k == fx->n_statics - 1)
        continue;
      if (k == 0 && fx->fault == FAULT_SLOT_RVA)
        s += 1;
      if (k == 0 && fx->fault == FAULT_DESC_RVA)
        d += 4;
      if (k == 1 && fx->fault == FAULT_DUPLICATE_ENTRY)
        {
          s = slot_rva[0];
          d = desc_rva[0];
        }
      entry = extend (&sect, 8);
      put32 (sect.p + entry, s);
      put32 (sect.p + entry + 4, d);
    }
  for (position = 0; position < n; position++)
    {
      const char *name;

      k = entry_import (fx, position);
      name = k >= fx->n_statics ? fx->delayed[k - fx->n_statics]
                                : fx->statics[k];

      if (fx->fault == FAULT_MISSING_ENTRY && k == fx->n_statics - 1)
        continue;
      if (fx->fault == FAULT_NAME_MISSING && position == n - 1)
        continue;
      if (k == 0 && fx->fault == FAULT_NAME_MISMATCH)
        name = "other.dll";
      if (k == 1 && fx->fault == FAULT_SLOTS_OVERLAP)
        name = "lib.dll";
      memcpy (sect.p + extend (&sect, strlen (name) + 1), name,
              strlen (name) + 1);
    }

  idata_raw = align (idata.used ? idata.used : 1, FILE_ALIGN);
  sect_raw = align (sect.used, FILE_ALIGN);
  image_end = sect_rva + (uint32_t) align (sect.used, SECTION_ALIGN);

  /* What sections hold beyond .idata and .dllpath goes after them in the
     file.  A table that runs out is a copy of a table without its
     terminator, in a section that ends where the copy does.  */
  if (static_runs_out)
    {
      table_off = extend (&tail, IMPORT_DESC_SIZE * fx->n_statics);
      memcpy (tail.p + table_off, idata.p + desc_off,
              IMPORT_DESC_SIZE * fx->n_statics);
      table_rva = image_end;
    }
  if (delay_runs_out)
    {
      table_off = extend (&tail, DELAY_DESC_SIZE * fx->n_delayed);
      memcpy (tail.p + table_off, idata.p + ddesc_off,
              DELAY_DESC_SIZE * fx->n_delayed);
      table_rva = image_end;
    }
  tail_off = HEADERS_SIZE + idata_raw + (fx->with_section ? sect_raw : 0);
  file_size = tail_off + tail.used;
  cert_off = file_size;
  if (fx->cert != CERT_NONE)
    file_size += CERT_SIZE;

  /* The section table, in order.  */
  headers[n_headers].name = ".idata";
  headers[n_headers].vsize = (uint32_t) idata.used;
  headers[n_headers].va = IDATA_RVA;
  headers[n_headers].raw = (uint32_t) idata_raw;
  headers[n_headers].ptr = HEADERS_SIZE;
  headers[n_headers++].flags = 0xc0000040;
  for (k = 0; k < (fx->fault == FAULT_TWO_SECTIONS ? 2u : 1u); k++)
    if (fx->with_section)
      {
        headers[n_headers].name = ".dllpath";
        headers[n_headers].vsize = fx->fault == FAULT_SECTION_SHORT
                                     ? SHORT_SECTION_SIZE
                                     : (uint32_t) sect.used;
        /* Its data, and the zeros after it, hold a slot.  */
        if (fx->fault == FAULT_SLOT_ON_RECORD)
          headers[n_headers].vsize = (uint32_t) sect_raw;
        /* A second section of the name is one section further up, so that
           only the name is wrong with it.  */
        headers[n_headers].va = (uint32_t) (sect_rva + k * SECTION_ALIGN);
        if (fx->fault == FAULT_SECTIONS_DESCEND)
          headers[n_headers].va = DESCENDING_VA;
        if (fx->fault == FAULT_SECTIONS_OVERLAP)
          headers[n_headers].va = OVERLAPPING_VA;
        headers[n_headers].raw = (uint32_t) sect_raw;
        headers[n_headers].ptr = fx->fault == FAULT_SECTION_PTR_PAST_END
                                   ? PTR_PAST_THE_END
                                   : (uint32_t) (HEADERS_SIZE + idata_raw);
        headers[n_headers++].flags = 0x42000040;
      }
  if (static_runs_out || delay_runs_out)
    {
      headers[n_headers].name = ".table";
      headers[n_headers].vsize = (uint32_t) (static_runs_out
                                               ? IMPORT_DESC_SIZE * fx->n_statics
                                               : DELAY_DESC_SIZE * fx->n_delayed);
      headers[n_headers].va = table_rva;
      headers[n_headers].raw = headers[n_headers].vsize;
      headers[n_headers].ptr = (uint32_t) (tail_off + table_off);
      headers[n_headers++].flags = 0x40000040;
    }

  file = xcalloc (1, file_size);
  memcpy (file, "MZ", 2);
  put32 (file + 0x3c, (uint32_t) pe);
  memcpy (file + pe, "PE\0\0", 4);
  put16 (file + pe + 4, fx->pe32 ? 0x14c : 0x8664);
  put16 (file + pe + 6, (uint32_t) n_headers);
  put16 (file + pe + 20, (uint32_t) opt_size);
  put16 (file + pe + 22, 0x22);
  opt = file + pe + 24;
  put16 (opt, fx->pe32 ? 0x10b : 0x20b);
  if (fx->pe32)
    put32 (opt + 28, PE32_IMAGE_BASE);
  else
    put64 (opt + 24, 0x140000000ull);
  put32 (opt + 32, SECTION_ALIGN);
  put32 (opt + 36, FILE_ALIGN);
  put32 (opt + 56, image_end);
  put32 (opt + 60, HEADERS_SIZE);
  put16 (opt + 68, 3);
  {
    size_t dirs = fx->pe32 ? 96 : 112;

    put32 (opt + dirs - 4, 16);
    if (fx->n_statics)
      {
        put32 (opt + dirs + 8 * 1, static_runs_out
                                     ? table_rva
                                     : (uint32_t) (IDATA_RVA + desc_off));
        put32 (opt + dirs + 8 * 1 + 4,
               (uint32_t) (IMPORT_DESC_SIZE
                           * (static_runs_out ? fx->n_statics : n_table)));
      }
    if (fx->cert != CERT_NONE)
      {
        put32 (opt + dirs + 8 * 4,
               fx->cert == CERT_SIZE_ONLY ? 0 : (uint32_t) cert_off);
        put32 (opt + dirs + 8 * 4 + 4,
               fx->cert == CERT_OFFSET_ONLY ? 0 : CERT_SIZE);
      }
    if (fx->n_delayed)
      {
        put32 (opt + dirs + 8 * 13, delay_runs_out
                                      ? table_rva
                                      : (uint32_t) (IDATA_RVA + ddesc_off));
        put32 (opt + dirs + 8 * 13 + 4,
               (uint32_t) (DELAY_DESC_SIZE
                           * (delay_runs_out ? fx->n_delayed
                                             : fx->n_delayed + 1)));
      }
  }

  sec = pe + 24 + opt_size;
  for (h = 0; h < n_headers; h++)
    put_header (file + sec + SECTION_HEADER_SIZE * h, &headers[h]);
  memcpy (file + HEADERS_SIZE, idata.p, idata.used);
  if (fx->with_section)
    memcpy (file + HEADERS_SIZE + idata_raw, sect.p, sect.used);
  memcpy (file + tail_off, tail.p, tail.used);
  if (fx->cert != CERT_NONE)
    memset (file + cert_off, 0xab, CERT_SIZE);

  if (fx->checksum)
    put32 (opt + 64, dllpath_checksum (file, file_size,
                                       (size_t) (opt + 64 - file)));

  free (idata.p);
  free (sect.p);
  free (tail.p);
  free (slot_rva);
  free (desc_rva);
  *size = file_size;
  return file;
}
