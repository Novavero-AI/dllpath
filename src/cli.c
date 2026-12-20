/* dllpath: the command line.

   SPDX-License-Identifier: Apache-2.0 */

#include "cli.h"
#include "pe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef DLLPATH_VERSION
#define DLLPATH_VERSION "0.1.0"
#endif

/* A PE image larger than this is not one a linker wrote.  */
#define MAX_FILE_SIZE ((size_t) 1 << 31)

static const char usage_text[] =
  "Usage: dllpath --list FILE\n"
  "       dllpath [--replace NAME PATH | --revert NAME]... FILE\n"
  "\n"
  "Write the absolute path of each DLL a PE file imports into the slot its\n"
  "linker reserved for the name (GNU ld --enable-dllpath-section).\n"
  "\n"
  "  --list             print the file's section and each import, one per\n"
  "                     line: kind (static or delayed), whether it has a\n"
  "                     slot (slot or none), the name it was linked as and\n"
  "                     the name it holds now, separated by tabs\n"
  "  --replace NAME PATH\n"
  "                     write PATH into the slot of each import linked as\n"
  "                     NAME; PATH is absolute, with a drive letter, and\n"
  "                     ends in NAME\n"
  "  --revert NAME      write back the name each import linked as NAME was\n"
  "                     linked with, undoing any path; reverting every\n"
  "                     import gives back the bytes the linker wrote\n"
  "  --help             print this text\n"
  "  --version          print dllpath's version\n";

static unsigned char *
read_file (const char *path, size_t *size, FILE *err)
{
  FILE *f = fopen (path, "rb");
  unsigned char *data;
  long end;

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open\n", path);
      return NULL;
    }
  if (fseek (f, 0, SEEK_END) != 0 || (end = ftell (f)) < 0
      || fseek (f, 0, SEEK_SET) != 0)
    {
      fprintf (err, "dllpath: %s: cannot read\n", path);
      fclose (f);
      return NULL;
    }
  if ((unsigned long) end > MAX_FILE_SIZE)
    {
      fprintf (err, "dllpath: %s: too large for a PE image\n", path);
      fclose (f);
      return NULL;
    }
  *size = (size_t) end;
  data = malloc (*size ? *size : 1);
  if (!data || fread (data, 1, *size, f) != *size)
    {
      fprintf (err, "dllpath: %s: cannot read\n", path);
      free (data);
      fclose (f);
      return NULL;
    }
  fclose (f);
  return data;
}

/* Overwrite the file in place: its size does not change, and only the
   bytes dllpath changed differ.  */
static int
write_file (const char *path, const unsigned char *data, size_t size,
            FILE *err)
{
  FILE *f = fopen (path, "r+b");

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open for writing\n", path);
      return -1;
    }
  if (fwrite (data, 1, size, f) != size)
    {
      fprintf (err, "dllpath: %s: cannot write\n", path);
      fclose (f);
      return -1;
    }
  if (fclose (f) != 0)
    {
      fprintf (err, "dllpath: %s: cannot write\n", path);
      return -1;
    }
  return 0;
}

static int
list (const char *path, FILE *out, FILE *err)
{
  struct dllpath_image img;
  char msg[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, i;

  data = read_file (path, &size, err);
  if (!data)
    return 1;
  if (dllpath_parse (&img, data, size, msg) != 0)
    {
      fprintf (err, "dllpath: %s: %s\n", path, msg);
      free (data);
      return 1;
    }
  if (img.has_section)
    fprintf (out, "section\t%d\t%lu\n", DLLPATH_FORMAT_VERSION,
             (unsigned long) img.slot_size);
  else
    fprintf (out, "section\tnone\n");
  for (i = 0; i < img.n_imports; i++)
    {
      const struct dllpath_import *imp = &img.imports[i];
      const char *current = dllpath_current (&img, imp);

      fprintf (out, "%s\t%s\t%s\t%s\n",
               imp->kind == DLLPATH_STATIC ? "static" : "delayed",
               imp->slotted ? "slot" : "none",
               imp->slotted ? imp->original : current, current);
    }
  dllpath_free (&img);
  free (data);
  return 0;
}

static int
replace (const char *path, const char **pairs, int n_pairs, FILE *err)
{
  struct dllpath_image img;
  char msg[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;
  int i, rc = 0;

  data = read_file (path, &size, err);
  if (!data)
    return 1;
  if (dllpath_parse (&img, data, size, msg) != 0)
    {
      fprintf (err, "dllpath: %s: %s\n", path, msg);
      free (data);
      return 1;
    }
  /* A pair whose path is NULL is a --revert.  */
  for (i = 0; i < n_pairs && rc == 0; i++)
    if ((pairs[2 * i + 1]
           ? dllpath_replace (&img, pairs[2 * i], pairs[2 * i + 1], msg)
           : dllpath_revert (&img, pairs[2 * i], msg))
        < 0)
      {
        fprintf (err, "dllpath: %s: %s\n", path, msg);
        rc = 1;
      }
  if (rc == 0)
    {
      dllpath_finish (&img);
      if (write_file (path, data, size, err) != 0)
        rc = 1;
    }
  dllpath_free (&img);
  free (data);
  return rc;
}

int
dllpath_cli (int argc, const char *const *argv, FILE *out, FILE *err)
{
  const char **pairs;
  const char *file = NULL;
  int i, n_pairs = 0, listing = 0, rc;

  pairs = malloc ((size_t) (argc > 0 ? argc : 1) * sizeof *pairs);
  if (!pairs)
    {
      fprintf (err, "dllpath: out of memory\n");
      return 1;
    }
  for (i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--help") == 0)
        {
          fputs (usage_text, out);
          free (pairs);
          return 0;
        }
      if (strcmp (argv[i], "--version") == 0)
        {
          fprintf (out, "dllpath %s\n", DLLPATH_VERSION);
          free (pairs);
          return 0;
        }
      if (strcmp (argv[i], "--list") == 0)
        listing = 1;
      else if (strcmp (argv[i], "--replace") == 0)
        {
          if (i + 2 >= argc)
            {
              fprintf (err, "dllpath: --replace takes a NAME and a PATH\n");
              free (pairs);
              return 2;
            }
          pairs[2 * n_pairs] = argv[i + 1];
          pairs[2 * n_pairs + 1] = argv[i + 2];
          n_pairs++;
          i += 2;
        }
      else if (strcmp (argv[i], "--revert") == 0)
        {
          if (i + 1 >= argc)
            {
              fprintf (err, "dllpath: --revert takes a NAME\n");
              free (pairs);
              return 2;
            }
          pairs[2 * n_pairs] = argv[i + 1];
          pairs[2 * n_pairs + 1] = NULL;
          n_pairs++;
          i += 1;
        }
      else if (argv[i][0] == '-' && argv[i][1] == '-')
        {
          fprintf (err, "dllpath: unknown option %s\n", argv[i]);
          free (pairs);
          return 2;
        }
      else if (file)
        {
          fprintf (err, "dllpath: one FILE at a time\n");
          free (pairs);
          return 2;
        }
      else
        file = argv[i];
    }

  if (!file || listing == (n_pairs > 0))
    {
      fputs (usage_text, err);
      free (pairs);
      return 2;
    }
  rc = listing ? list (file, out, err) : replace (file, pairs, n_pairs, err);
  free (pairs);
  return rc;
}
