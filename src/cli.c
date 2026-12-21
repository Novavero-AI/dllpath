/* dllpath: the command line.

   SPDX-License-Identifier: Apache-2.0 */

#include "cli.h"
#include "pe.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef DLLPATH_VERSION
#define DLLPATH_VERSION "0.1.0"
#endif

/* A PE image larger than this is not one a linker wrote.  A file this size
   has every byte's offset below 2^31, which a 32-bit long, the type fseek
   takes, holds.  */
#define MAX_FILE_SIZE ((size_t) 1 << 31)

/* The size of the buffer a file is read into at first, which doubles while
   the file goes on.  */
#define INITIAL_READ_SIZE ((size_t) 1 << 16)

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

/* The most characters of a reason an open reports.  */
#define REASON_SIZE 256

/* Write TEXT into WHY, which holds REASON_SIZE bytes.  */
static void
give_reason (char *why, const char *text)
{
  snprintf (why, REASON_SIZE, "%s", text);
}

/* Read F to its end, without asking its size first: ftell answers in a long,
   which is 32 bits on Windows, and the read finds the end as well.  Return
   the bytes in a buffer the caller frees, and their number in *SIZE; or NULL
   with the reason in WHY, which holds REASON_SIZE bytes.  The buffer grows
   to one byte more than MAX_FILE_SIZE at most, so a file past that is told
   from one that ends there.  */
static unsigned char *
read_all (FILE *f, size_t *size, char *why)
{
  size_t capacity = INITIAL_READ_SIZE, used = 0;
  unsigned char *data = malloc (capacity), *grown;

  while (data)
    {
      used += fread (data + used, 1, capacity - used, f);
      if (used < capacity)
        {
          if (!ferror (f))
            {
              *size = used;
              return data;
            }
          snprintf (why, REASON_SIZE, "cannot read: %s", strerror (errno));
          free (data);
          return NULL;
        }
      if (capacity > MAX_FILE_SIZE)
        {
          give_reason (why, "too large for a PE image");
          free (data);
          return NULL;
        }
      capacity = capacity > MAX_FILE_SIZE / 2 ? MAX_FILE_SIZE + 1
                                              : capacity * 2;
      grown = realloc (data, capacity);
      if (!grown)
        break;
      data = grown;
    }
  /* The first allocation or a growth failed; DATA, if set, is still whole.  */
  free (data);
  give_reason (why, "out of memory");
  return NULL;
}

static unsigned char *
read_file (const char *path, size_t *size, FILE *err)
{
  char why[REASON_SIZE];
  FILE *f = fopen (path, "rb");
  unsigned char *data;

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open: %s\n", path, strerror (errno));
      return NULL;
    }
  data = read_all (f, size, why);
  fclose (f);
  if (!data)
    fprintf (err, "dllpath: %s: %s\n", path, why);
  return data;
}

/* A range of the file that differs from the file as read.  */
struct span
{
  size_t off;
  size_t len;
};

/* Set *SPAN to the part of the LEN bytes at OFF between the first and the
   last that differ between BEFORE and DATA.  Return 0 if none differs.  */
static int
changed_span (const unsigned char *before, const unsigned char *data,
              size_t off, size_t len, struct span *span)
{
  size_t first = 0, end = len;

  while (first < len && before[off + first] == data[off + first])
    first++;
  if (first == len)
    return 0;
  while (before[off + end - 1] == data[off + end - 1])
    end--;
  span->off = off + first;
  span->len = end - first;
  return 1;
}

/* Write the N spans of DATA into the file at PATH, in place: the file's size
   does not change.  */
static int
write_spans (const char *path, const unsigned char *data,
             const struct span *spans, size_t n, FILE *err)
{
  FILE *f = fopen (path, "r+b");
  size_t i;
  int e;

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open for writing: %s\n", path,
               strerror (errno));
      return -1;
    }
  for (i = 0; i < n; i++)
    /* A span lies inside the file as read, which MAX_FILE_SIZE bounds, so
       its offset fits a long.  */
    if (fseek (f, (long) spans[i].off, SEEK_SET) != 0
        || fwrite (data + spans[i].off, 1, spans[i].len, f) != spans[i].len)
      {
        e = errno;
        fclose (f);
        fprintf (err, "dllpath: %s: cannot write: %s\n", path, strerror (e));
        return -1;
      }
  if (fclose (f) != 0)
    {
      fprintf (err, "dllpath: %s: cannot write: %s\n", path,
               strerror (errno));
      return -1;
    }
  return 0;
}

/* Write what the operations changed in IMG into the file at PATH, where
   BEFORE is the file as it was read: the slots that changed, then the
   checksum.  A file no operation changed is not opened for writing.  */
static int
write_changes (const char *path, struct dllpath_image *img,
               const unsigned char *before, FILE *err)
{
  struct span *spans = calloc (img->n_imports + 1, sizeof *spans);
  size_t n = 0, i;
  int rc = 0;

  if (!spans)
    {
      fprintf (err, "dllpath: out of memory\n");
      return -1;
    }
  for (i = 0; i < img->n_imports; i++)
    if (img->imports[i].slotted
        && changed_span (before, img->data, img->imports[i].name_off,
                         img->slot_size, &spans[n]))
      n++;
  if (n > 0)
    {
      dllpath_finish (img);
      if (img->size >= 4 && img->checksum_off <= img->size - 4
          && changed_span (before, img->data, img->checksum_off, 4,
                           &spans[n]))
        n++;
      rc = write_spans (path, img->data, spans, n, err);
    }
  free (spans);
  return rc;
}

/* Print the listing of IMG to OUT.  Return 0, or -1 with errno set for the
   write that failed.  */
static int
print_listing (FILE *out, const struct dllpath_image *img)
{
  size_t i;

  if ((img->has_section ? fprintf (out, "section\t%d\t%lu\n",
                                   DLLPATH_FORMAT_VERSION,
                                   (unsigned long) img->slot_size)
                        : fprintf (out, "section\tnone\n"))
      < 0)
    return -1;
  for (i = 0; i < img->n_imports; i++)
    {
      const struct dllpath_import *imp = &img->imports[i];
      const char *current = dllpath_current (img, imp);

      if (fprintf (out, "%s\t%s\t%s\t%s\n",
                   imp->kind == DLLPATH_STATIC ? "static" : "delayed",
                   imp->slotted ? "slot" : "none",
                   imp->slotted ? imp->original : current, current)
          < 0)
        return -1;
    }
  if (fflush (out) != 0)
    return -1;
  if (ferror (out))
    {
      errno = EIO;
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
  size_t size;
  int rc = 0;

  data = read_file (path, &size, err);
  if (!data)
    return 1;
  if (dllpath_parse (&img, data, size, msg) != 0)
    {
      fprintf (err, "dllpath: %s: %s\n", path, msg);
      free (data);
      return 1;
    }
  if (print_listing (out, &img) != 0)
    {
      fprintf (err, "dllpath: %s: cannot write the listing: %s\n", path,
               strerror (errno));
      rc = 1;
    }
  dllpath_free (&img);
  free (data);
  return rc;
}

static int
replace (const char *path, const char **pairs, int n_pairs, FILE *err)
{
  struct dllpath_image img;
  char msg[DLLPATH_ERROR_SIZE];
  unsigned char *data, *before;
  size_t size;
  int i, rc = 0;

  data = read_file (path, &size, err);
  if (!data)
    return 1;
  before = malloc (size ? size : 1);
  if (!before)
    {
      fprintf (err, "dllpath: %s: out of memory\n", path);
      free (data);
      return 1;
    }
  memcpy (before, data, size);
  if (dllpath_parse (&img, data, size, msg) != 0)
    {
      fprintf (err, "dllpath: %s: %s\n", path, msg);
      free (before);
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
  if (rc == 0 && write_changes (path, &img, before, err) != 0)
    rc = 1;
  dllpath_free (&img);
  free (before);
  free (data);
  return rc;
}

int
dllpath_cli (int argc, const char *const *argv, FILE *out, FILE *err)
{
  const char **pairs;
  const char *file = NULL;
  int i, n_pairs = 0, listing = 0, rc;

  pairs = calloc ((size_t) (argc > 0 ? argc : 1), sizeof *pairs);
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
