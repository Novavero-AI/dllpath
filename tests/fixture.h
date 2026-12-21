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
  FAULT_VERSION_2,      /* the section has this layout, with its version
                           field set to 2 */
  FAULT_NAME_MISMATCH,  /* a slot holds another name than its entry's */
  FAULT_MISSING_ENTRY,  /* a descriptor has no entry */
  FAULT_DUPLICATE_ENTRY,/* two entries name one descriptor */
  FAULT_UNTERMINATED,   /* a slot is full, with no NUL */
  FAULT_SLOT_PAST_END,  /* the last slot runs past its section */
  FAULT_SECTIONS_DESCEND,/* the .dllpath section is below .idata in
                            address, and after it in the section table */
  FAULT_SECTIONS_OVERLAP,/* the .dllpath section starts inside .idata */
  FAULT_PADDING_DIRTY,  /* a byte after the first slot's name is not zero */
  FAULT_SLOTS_OVERLAP,  /* the second descriptor names the middle of the
                           first slot's name, where a name of its own ends
                           with the slot's zeros */
  FAULT_SECTION_PTR_PAST_END,/* the .dllpath section's data starts past the
                                end of the file */
  FAULT_TERMINATOR_NAME_ONLY,/* the import table ends in a descriptor whose
                                Name is zero and whose other fields are not */
  FAULT_FIRST_THUNK_ZERO,/* the second import descriptor has no
                            FirstThunk, and names a DLL */
  FAULT_DELAY_NAME_UNREADABLE,/* a delay import descriptor names an address
                                 in no section */
  FAULT_DELAY_VA_BELOW_BASE,/* a 32-bit image's delay import descriptor in
                               the virtual address form names an address
                               below the image base */
  FAULT_NO_TERMINATOR,  /* DLLPATH_MAX_DESCRIPTORS descriptors of the import
                           table, none of them its end */
  FAULT_STATIC_TABLE_RUNS_OUT,/* the import table's section ends where its
                                 last descriptor does, with no terminator */
  FAULT_DELAY_TABLE_RUNS_OUT, /* the same for the delay import table */
  FAULT_SECTION_SHORT,  /* the .dllpath section is shorter than its header */
  FAULT_COUNTS_TOO_BIG, /* the .dllpath section counts more import entries
                           than it holds */
  FAULT_DELAYED_COUNT_TOO_BIG,/* the same for the delay import entries */
  FAULT_NAME_MISSING,   /* the last entry's name is not in the section */
  FAULT_TWO_SECTIONS,   /* two sections are named .dllpath */
  FAULT_NAME_TOO_LONG,  /* the first import's name has no end within the
                           bytes dllpath reads for one */
  FAULT_SLOT_ON_TERMINATOR,/* the only import, a static one, has its name and
                              so its slot where the import table's
                              terminator is, whose Name stays zero */
  FAULT_SLOT_ON_DELAY_TERMINATOR,/* the same for the only import, a delayed
                                    one, and the delay import table */
  FAULT_SLOT_ON_RECORD, /* the only import's slot is the .dllpath section's
                           own record of its name, followed by zeros */
  FAULT_SLOT_ON_DESCRIPTOR/* the only import, a static one, has its name and
                             so its slot over the TimeDateStamp and
                             ForwarderChain of its own descriptor, which hold
                             zeros */
};

/* What the image's certificate table, data directory 4, holds.  The image is
   signed where the table's size is not zero, whatever its offset says.  */
enum fixture_certificate
{
  CERT_NONE,
  CERT_SIGNED,          /* 16 bytes at their offset */
  CERT_OFFSET_ONLY,     /* an offset and no size */
  CERT_SIZE_ONLY        /* a size and no offset */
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
  uint32_t pe_offset;   /* e_lfanew, 0x80 if 0; an odd one leaves the
                           checksum field off a 16-bit word boundary */
  int checksum;         /* write a checksum, as a linker may */
  enum fixture_certificate cert;
  int delay_va;         /* delay import descriptors in the virtual address
                           form: the RVA attribute clear, and in a 32-bit
                           image the addresses virtual */
  int reverse_entries;  /* list each group's entries last descriptor
                           first, which the format allows */
  enum fixture_fault fault;
};

/* The image, which the caller frees, and its size in *SIZE.  */
unsigned char *fixture_build (const struct fixture *fx, size_t *size);

/* malloc and calloc for the tests: an allocation that fails aborts, so no
   test dereferences NULL.  SIZE and COUNT are not zero.  */
void *xmalloc (size_t size);
void *xcalloc (size_t count, size_t size);

#endif
