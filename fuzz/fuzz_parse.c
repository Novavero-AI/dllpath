/* A libFuzzer target for the PE parser and the slot writer:
   make fuzz, then ./fuzz_parse fuzz/corpus.

   SPDX-License-Identifier: Apache-2.0 */

#include "../src/pe.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *copy = malloc (size ? size : 1);
  size_t i;

  if (!copy)
    return 0;
  if (size)
    memcpy (copy, data, size);
  if (dllpath_parse (&img, copy, size, err) == 0)
    {
      for (i = 0; i < img.n_imports; i++)
        {
          const struct dllpath_import *imp = &img.imports[i];
          const char *name = imp->slotted ? imp->original
                                          : dllpath_current (&img, imp);
          char path[512];
          size_t len = strlen (name);

          (void) strlen (dllpath_current (&img, imp));
          if (len < sizeof path - 8)
            {
              memcpy (path, "C:\\s\\", 5);
              memcpy (path + 5, name, len + 1);
              dllpath_replace (&img, name, path, err);
              dllpath_revert (&img, name, err);
            }
        }
      dllpath_finish (&img);
      dllpath_free (&img);
    }
  free (copy);
  return 0;
}
