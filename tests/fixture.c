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
#define IDATA_CAPACITY 0x10000
#define SECTION_HEADER_SIZE 40

/* A file offset no fixture reaches.  */
#define PAST_THE_END 0x7ffffff0u

/* Bytes of raw data the early section of FAULT_SECTIONS_OVERLAP maps: room
   for a name, not for a slot.  */
#define EARLY_SIZE 16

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

/* LEN zeroed bytes of the area, aligned to 8; return their offset.  */
static size_t
take (struct area *a, size_t len)
{
  size_t off = align (a->used, 8);

  a->used = off + len;
  return off;
}

static void
put_pointer (const struct fixture *fx, unsigned char *p, uint32_t rva)
{
  if (fx->pe32)
    put32 (p, rva);
  else
    put64 (p, rva);
}

unsigned char *
fixture_build (const struct fixture *fx, size_t *size)
{
  uint32_t slot_size = fx->slot_size ? fx->slot_size : 301;
  size_t ptr_size = fx->pe32 ? 4 : 8;
  size_t n = fx->n_statics + fx->n_delayed;
  uint32_t *slot_rva = xcalloc (n + 1, sizeof *slot_rva);
  uint32_t *desc_rva = xcalloc (n + 1, sizeof *desc_rva);
  struct area idata, sect;
  unsigned char *file, *opt;
  size_t desc_off = 0, ddesc_off = 0, last_name_end = 0, k;
  size_t idata_raw, sect_raw, tail_off, file_size, cert_off;
  uint32_t sect_rva, n_entries_static, n_entries;
  int overlap = fx->fault == FAULT_SECTIONS_OVERLAP;
  int n_sections = (fx->with_section ? 2 : 1) + overlap;
  size_t opt_size = fx->pe32 ? 96 + 16 * 8 : 112 + 16 * 8;
  size_t pe = 0x80, sec;

  idata.p = xcalloc (1, IDATA_CAPACITY);
  idata.used = 0;
  sect.p = xcalloc (1, IDATA_CAPACITY);
  sect.used = 0;

  if (fx->n_statics)
    desc_off = take (&idata, 20 * (fx->n_statics + 1));
  if (fx->n_delayed)
    ddesc_off = take (&idata, 32 * (fx->n_delayed + 1));

  for (k = 0; k < n; k++)
    {
      int delayed = k >= fx->n_statics;
      const char *name = delayed ? fx->delayed[k - fx->n_statics]
                                 : fx->statics[k];
      size_t name_size = fx->with_section ? slot_size : strlen (name) + 1;
      size_t name_off, hint_off, ilt_off, iat_off;

      name_off = take (&idata, name_size);
      last_name_end = name_off + strlen (name) + 1;
      memcpy (idata.p + name_off, name, strlen (name));
      if (fx->fault == FAULT_UNTERMINATED && k == 0)
        memset (idata.p + name_off, 'a', name_size);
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
          unsigned char *d = idata.p + desc_off + 20 * k;

          desc_rva[k] = (uint32_t) (IDATA_RVA + desc_off + 20 * k);
          put32 (d, (uint32_t) (IDATA_RVA + ilt_off));
          if (fx->fault == FAULT_SLOTS_OVERLAP && k == 1)
            slot_rva[k] = slot_rva[0] + 2;
          put32 (d + 12, slot_rva[k]);
          put32 (d + 16, (uint32_t) (IDATA_RVA + iat_off));
        }
      else
        {
          size_t j = k - fx->n_statics;
          unsigned char *d = idata.p + ddesc_off + 32 * j;
          size_t hmod_off = take (&idata, ptr_size);

          desc_rva[k] = (uint32_t) (IDATA_RVA + ddesc_off + 32 * j);
          put32 (d, 1);
          put32 (d + 4, slot_rva[k]);
          put32 (d + 8, (uint32_t) (IDATA_RVA + hmod_off));
          put32 (d + 12, (uint32_t) (IDATA_RVA + iat_off));
          put32 (d + 16, (uint32_t) (IDATA_RVA + ilt_off));
        }
    }
  /* End the section's virtual size right after the last name, so its slot
     runs past the section.  */
  if (fx->fault == FAULT_SLOT_PAST_END)
    idata.used = last_name_end;

  /* The .dllpath section.  */
  n_entries_static = (uint32_t) fx->n_statics;
  n_entries = (uint32_t) n;
  if (fx->fault == FAULT_MISSING_ENTRY && n_entries_static > 0)
    n_entries_static--;
  take (&sect, 16);
  put32 (sect.p, fx->fault == FAULT_VERSION_2 ? 2 : DLLPATH_FORMAT_VERSION);
  put32 (sect.p + 4, fx->section_slot_size ? fx->section_slot_size
                                            : slot_size);
  put32 (sect.p + 8, n_entries_static);
  put32 (sect.p + 12, (uint32_t) fx->n_delayed);
  sect.used = 16;
  for (k = 0; k < n; k++)
    {
      uint32_t s = slot_rva[k], d = desc_rva[k];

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
      put32 (sect.p + sect.used, s);
      put32 (sect.p + sect.used + 4, d);
      sect.used += 8;
    }
  (void) n_entries;
  for (k = 0; k < n; k++)
    {
      const char *name = k >= fx->n_statics ? fx->delayed[k - fx->n_statics]
                                            : fx->statics[k];

      if (fx->fault == FAULT_MISSING_ENTRY && k == fx->n_statics - 1)
        continue;
      if (k == 0 && fx->fault == FAULT_NAME_MISMATCH)
        name = "other.dll";
      if (k == 1 && fx->fault == FAULT_SLOTS_OVERLAP)
        name = "lib.dll";
      memcpy (sect.p + sect.used, name, strlen (name) + 1);
      sect.used += strlen (name) + 1;
    }

  idata_raw = align (idata.used ? idata.used : 1, FILE_ALIGN);
  sect_raw = align (sect.used, FILE_ALIGN);
  sect_rva = (uint32_t) (IDATA_RVA + align (idata.used ? idata.used : 1,
                                            SECTION_ALIGN));
  tail_off = HEADERS_SIZE + idata_raw + (fx->with_section ? sect_raw : 0);
  file_size = tail_off + (overlap ? EARLY_SIZE : 0);
  cert_off = file_size;
  if (fx->is_signed)
    file_size += 16;

  file = xcalloc (1, file_size);
  memcpy (file, "MZ", 2);
  put32 (file + 0x3c, (uint32_t) pe);
  memcpy (file + pe, "PE\0\0", 4);
  put16 (file + pe + 4, fx->pe32 ? 0x14c : 0x8664);
  put16 (file + pe + 6, (uint32_t) n_sections);
  put16 (file + pe + 20, (uint32_t) opt_size);
  put16 (file + pe + 22, 0x22);
  opt = file + pe + 24;
  put16 (opt, fx->pe32 ? 0x10b : 0x20b);
  if (fx->pe32)
    put32 (opt + 28, 0x400000);
  else
    put64 (opt + 24, 0x140000000ull);
  put32 (opt + 32, SECTION_ALIGN);
  put32 (opt + 36, FILE_ALIGN);
  put32 (opt + 56, sect_rva + (uint32_t) align (sect.used, SECTION_ALIGN));
  put32 (opt + 60, HEADERS_SIZE);
  put16 (opt + 68, 3);
  {
    size_t dirs = fx->pe32 ? 96 : 112;

    put32 (opt + dirs - 4, 16);
    if (fx->n_statics)
      {
        put32 (opt + dirs + 8 * 1, (uint32_t) (IDATA_RVA + desc_off));
        put32 (opt + dirs + 8 * 1 + 4, (uint32_t) (20 * (fx->n_statics + 1)));
      }
    if (fx->is_signed)
      {
        put32 (opt + dirs + 8 * 4, (uint32_t) cert_off);
        put32 (opt + dirs + 8 * 4 + 4, 16);
      }
    if (fx->n_delayed)
      {
        put32 (opt + dirs + 8 * 13, (uint32_t) (IDATA_RVA + ddesc_off));
        put32 (opt + dirs + 8 * 13 + 4,
               (uint32_t) (32 * (fx->n_delayed + 1)));
      }
  }

  sec = pe + 24 + opt_size;
  if (overlap)
    {
      /* The first section holding the first slot's first byte maps a copy of
         the name at the end of the file, where only EARLY_SIZE bytes of room
         are.  */
      size_t first_name = slot_rva[0] - IDATA_RVA;

      memcpy (file + sec, ".early", 6);
      put32 (file + sec + 8, EARLY_SIZE);
      put32 (file + sec + 12, slot_rva[0]);
      put32 (file + sec + 16, EARLY_SIZE);
      put32 (file + sec + 20, (uint32_t) tail_off);
      put32 (file + sec + 36, 0x40000040);
      memcpy (file + tail_off, idata.p + first_name,
              strlen ((const char *) idata.p + first_name) + 1);
      sec += SECTION_HEADER_SIZE;
    }
  memcpy (file + sec, ".idata", 6);
  put32 (file + sec + 8, (uint32_t) idata.used);
  put32 (file + sec + 12, IDATA_RVA);
  put32 (file + sec + 16, (uint32_t) idata_raw);
  put32 (file + sec + 20, HEADERS_SIZE);
  put32 (file + sec + 36, 0xc0000040);
  memcpy (file + HEADERS_SIZE, idata.p, idata.used);
  if (fx->with_section)
    {
      sec += SECTION_HEADER_SIZE;
      memcpy (file + sec, ".dllpath", 8);
      put32 (file + sec + 8, (uint32_t) sect.used);
      put32 (file + sec + 12, sect_rva);
      put32 (file + sec + 16, (uint32_t) sect_raw);
      put32 (file + sec + 20, fx->fault == FAULT_SECTION_PTR_PAST_END
                                ? PAST_THE_END
                                : (uint32_t) (HEADERS_SIZE + idata_raw));
      put32 (file + sec + 36, 0x42000040);
      memcpy (file + HEADERS_SIZE + idata_raw, sect.p, sect.used);
    }
  if (fx->is_signed)
    memset (file + cert_off, 0xab, 16);

  if (fx->checksum)
    put32 (opt + 64, dllpath_checksum (file, file_size,
                                       (size_t) (opt + 64 - file)));

  free (idata.p);
  free (sect.p);
  free (slot_rva);
  free (desc_rva);
  *size = file_size;
  return file;
}
