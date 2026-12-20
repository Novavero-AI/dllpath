/* dllpath: the program.

   SPDX-License-Identifier: Apache-2.0 */

#include "cli.h"

#include <stdio.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int
main (int argc, char **argv)
{
#ifdef _WIN32
  /* Lines end in LF alone, as on every other system, so a script reads a
     name without a CR.  */
  _setmode (_fileno (stdout), _O_BINARY);
#endif
  return dllpath_cli (argc, (const char *const *) argv, stdout, stderr);
}
