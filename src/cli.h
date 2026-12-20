/* dllpath: the command line, as a function the tests can call.

   SPDX-License-Identifier: Apache-2.0 */

#ifndef DLLPATH_CLI_H
#define DLLPATH_CLI_H

#include <stdio.h>

/* Run dllpath with ARGV, writing to OUT and ERR.  Return the exit status:
   0 on success, 1 on an error, 2 on a usage error.  */
int dllpath_cli (int argc, const char *const *argv, FILE *out, FILE *err);

#endif
