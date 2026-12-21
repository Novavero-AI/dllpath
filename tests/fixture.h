/* Build PE images for the tests: an import table, a delay import table and
   a .dllpath section laid out as GNU ld lays them out with
   --enable-dllpath-section, or broken in one chosen way.

   SPDX-License-Identifier: Apache-2.0 */

#ifndef DLLPATH_FIXTURE_H
#define DLLPATH_FIXTURE_H

#include <stddef.h>
#include <stdint.h>

enum fixture_fault
{
  FAULT_NONE,
  FAULT_SLOT_RVA,       /* an entry's slot is not its descriptor's name */
  FAULT_DESC_RVA,       /* an entry names no descriptor */
  FAULT_VERSION_2,      /* the section is fixPath's format */
  FAULT_NAME_MISMATCH,  /* a slot holds another name than its entry's */
  FAULT_MISSING_ENTRY,  /* a descriptor has no entry */
  FAULT_DUPLICATE_ENTRY,/* two entries name one descriptor */
  FAULT_UNTERMINATED,   /* a slot is full, with no NUL */
  FAULT_SLOT_PAST_END,  /* the last slot runs past its section */
  FAULT_SECTIONS_OVERLAP,/* an earlier section holds the first slot's name
                            from a copy elsewhere in the file, and a later
                            one holds the whole slot */
  FAULT_PADDING_DIRTY,  /* a byte after the first slot's name is not zero */
  FAULT_SLOTS_OVERLAP,  /* the second descriptor names the middle of the
                           first slot's name, where a name of its own ends
                           with the slot's zeros */
  FAULT_SECTION_PTR_PAST_END /* the .dllpath section's data starts past the
                                end of the file */
};

struct fixture
{
  const char *const *statics;
  size_t n_statics;
  const char *const *delayed;
  size_t n_delayed;
  int with_section;
  uint32_t slot_size;   /* the bytes each slot reserves, 301 if 0 */
  uint32_t section_slot_size; /* what the .dllpath section says, slot_size
                                 if 0 */
  int pe32;             /* a 32-bit image, else PE32+ */
  int checksum;         /* write a checksum, as a linker may */
  int is_signed;        /* give the image a certificate table */
  enum fixture_fault fault;
};

/* The image, which the caller frees, and its size in *SIZE.  */
unsigned char *fixture_build (const struct fixture *fx, size_t *size);

/* malloc and calloc for the tests: an allocation that fails aborts, so no
   test dereferences NULL.  SIZE and COUNT are not zero.  */
void *xmalloc (size_t size);
void *xcalloc (size_t count, size_t size);

#endif
