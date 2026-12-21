/* dllpath: read a PE image's import tables and its .dllpath section, and
   write a DLL's path into its slot.  docs/reference/dllpath-section.md describes the
   section.

   SPDX-License-Identifier: Apache-2.0 */

#ifndef DLLPATH_PE_H
#define DLLPATH_PE_H

#include <stddef.h>
#include <stdint.h>

/* The section format version dllpath reads and the linker writes.  */
#define DLLPATH_FORMAT_VERSION 3

/* The longest import name, NUL included, that dllpath writes.  The loader's
   real limit is to be measured (Novavero-AI/nova-pkgs#16); until then it is
   MAX_PATH.  */
#define DLLPATH_LOADER_LIMIT 260

#define DLLPATH_ERROR_SIZE 512

enum dllpath_kind
{
  DLLPATH_STATIC,
  DLLPATH_DELAYED
};

struct dllpath_import
{
  enum dllpath_kind kind;
  uint32_t desc_rva;    /* the descriptor that names the DLL */
  uint32_t name_rva;    /* the name, as the descriptor gives it */
  size_t name_off;      /* the name's offset in the file */
  size_t name_room;     /* bytes from name_off to the end of its section */
  int slotted;          /* a .dllpath entry covers this import */
  char *original;       /* the name the DLL was linked as */
};

struct dllpath_image
{
  unsigned char *data;  /* the file, which dllpath_replace changes */
  size_t size;
  int pe32plus;
  uint64_t image_base;
  size_t checksum_off;
  int is_signed;        /* the certificate table is not empty */
  int has_section;
  uint32_t slot_size;
  struct dllpath_import *imports;
  size_t n_imports;
};

/* Whether A and B are the same DLL name: equal without regard to ASCII case,
   as the loader compares them.  */
int dllpath_name_equal (const char *a, const char *b);

/* Parse SIZE bytes at DATA, which stay the caller's and must outlive IMG.
   Return 0, or -1 with a message in ERR.  */
int dllpath_parse (struct dllpath_image *img, unsigned char *data,
                   size_t size, char *err);

void dllpath_free (struct dllpath_image *img);

/* The name IMP holds now, NUL-terminated inside the file.  */
const char *dllpath_current (const struct dllpath_image *img,
                             const struct dllpath_import *imp);

/* Write PATH into the slot of every import linked as NAME (compared without
   regard to case).  PATH is absolute, with a drive letter, and ends in
   NAME.  Return the number of slots written, or -1 with a message in ERR,
   having changed nothing.  The checksum is not updated: call
   dllpath_finish after the last replacement.  */
int dllpath_replace (struct dllpath_image *img, const char *name,
                     const char *path, char *err);

/* Write back into the slot of every import linked as NAME the name it was
   linked as, in the linker's spelling, undoing any path.  Return and
   update as dllpath_replace does.  */
int dllpath_revert (struct dllpath_image *img, const char *name, char *err);

/* Update the PE checksum if the linker wrote one.  */
void dllpath_finish (struct dllpath_image *img);

/* The PE checksum of a file, the field at CHECKSUM_OFF read as zero.  */
uint32_t dllpath_checksum (const unsigned char *data, size_t size,
                           size_t checksum_off);

#endif
