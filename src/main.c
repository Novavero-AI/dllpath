/* dllpath: the program.

   SPDX-License-Identifier: Apache-2.0 */

#include "cli.h"

#include <stdio.h>

#ifdef _WIN32

#include <fcntl.h>
#include <io.h>
#include <stdlib.h>
#include <windows.h>

/* The UTF-8 form of the wide string ARG, in memory the caller frees, or NULL
   if ARG is not valid UTF-16 or memory ran out.  */
static char *
utf8_argument (const wchar_t *arg)
{
  int size = WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS, arg, -1,
                                  NULL, 0, NULL, NULL);
  char *utf8;

  if (size <= 0)
    return NULL;
  utf8 = malloc ((size_t) size);
  if (utf8
      && WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS, arg, -1, utf8,
                              size, NULL, NULL) != size)
    {
      free (utf8);
      return NULL;
    }
  return utf8;
}

int wmain (int argc, wchar_t **wargv);

/* The arguments arrive as UTF-16 and go to the command line as UTF-8, which
   it opens as UTF-16 again.  NTFS allows a file name with an unpaired
   surrogate, which has no UTF-8 form: the conversion refuses it, so dllpath
   cannot open such a file.  */
int
wmain (int argc, wchar_t **wargv)
{
  char **argv = calloc ((size_t) argc + 1, sizeof *argv);
  int i, rc = 2;

  if (!argv)
    {
      fputs ("dllpath: out of memory\n", stderr);
      return 1;
    }
  for (i = 0; i < argc; i++)
    {
      argv[i] = utf8_argument (wargv[i]);
      if (!argv[i])
        {
          fprintf (stderr, "dllpath: argument %d is not valid text\n", i);
          break;
        }
    }
  if (i == argc)
    {
      /* Lines end in LF alone, as on every other system, so a script reads
         a name without a CR.  */
      _setmode (_fileno (stdout), _O_BINARY);
      rc = dllpath_cli (argc, (const char *const *) argv, stdout, stderr);
    }
  for (i = 0; i < argc; i++)
    free (argv[i]);
  free (argv);
  return rc;
}

#else

int
main (int argc, char **argv)
{
  return dllpath_cli (argc, (const char *const *) argv, stdout, stderr);
}

#endif
