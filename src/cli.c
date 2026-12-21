/* dllpath: the command line.

   SPDX-License-Identifier: Apache-2.0 */

#include "cli.h"
#include "pe.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <wchar.h>
#include <windows.h>
#endif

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
  "       dllpath (--replace NAME PATH | --revert NAME)... FILE\n"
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
  "                     NAME; PATH is absolute, with a drive letter, ASCII,\n"
  "                     and ends in NAME; / or \\ separates its parts, and\n"
  "                     \\ is what is written; no part is empty, . or ..\n"
  "  --revert NAME      write back the name each import linked as NAME was\n"
  "                     linked with, undoing any path; reverting every\n"
  "                     import gives back the bytes the linker wrote\n"
  "  --                 end the options: the next argument is FILE\n"
  "  --help             print this text\n"
  "  --version          print dllpath's version\n"
  "\n"
  "Each NAME is named by one --replace or --revert only.  If any cannot be\n"
  "done, FILE is left as it is, and FILE is written only if a byte changes.\n";

/* The most characters of a reason an open reports.  */
#define REASON_SIZE 256

/* Write TEXT into WHY, which holds REASON_SIZE bytes.  */
static void
give_reason (char *why, const char *text)
{
  snprintf (why, REASON_SIZE, "%s", text);
}

#ifdef _WIN32

/* Write into WHY the system's message for the Windows error CODE.  */
static void
give_system_reason (char *why, DWORD code)
{
  DWORD length = FormatMessageA (FORMAT_MESSAGE_FROM_SYSTEM
                                   | FORMAT_MESSAGE_IGNORE_INSERTS,
                                 NULL, code, 0, why, REASON_SIZE, NULL);

  /* A message ends in a period and a line break.  */
  while (length > 0
         && strchr (".\r\n ", why[length - 1]) != NULL)
    why[--length] = 0;
  if (length == 0)
    snprintf (why, REASON_SIZE, "Windows error %lu", (unsigned long) code);
}

/* The wide-character form of the UTF-8 PATH, in memory the caller frees, or
   NULL with the reason in WHY.  */
static wchar_t *
widen (const char *path, char *why)
{
  int count = MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                                   NULL, 0);
  wchar_t *wide;

  if (count <= 0)
    {
      give_reason (why, "the name is not valid UTF-8");
      return NULL;
    }
  wide = malloc ((size_t) count * sizeof *wide);
  if (!wide)
    {
      give_reason (why, strerror (ENOMEM));
      return NULL;
    }
  if (MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide,
                           count) != count)
    {
      free (wide);
      give_reason (why, "the name is not valid UTF-8");
      return NULL;
    }
  return wide;
}

/* Whether the wide string S starts with PREFIX.  */
static int
starts_with (const wchar_t *s, const wchar_t *prefix)
{
  return wcsncmp (s, prefix, wcslen (prefix)) == 0;
}

/* Whether PATH names its file in a Windows namespace: with the \\?\ prefix
   that lifts the path limit, or the \\.\ prefix of a device, or \??\ of the
   NT form.  Windows takes such a name as it is, so nothing is added to it.  */
static int
has_namespace_prefix (const wchar_t *path)
{
  return starts_with (path, L"\\\\?\\") || starts_with (path, L"\\\\.\\")
         || starts_with (path, L"\\??\\");
}

/* A copy of the wide string WIDE, in memory the caller frees, or NULL with
   the reason in WHY.  */
static wchar_t *
copy_wide (const wchar_t *wide, char *why)
{
  size_t size = (wcslen (wide) + 1) * sizeof *wide;
  wchar_t *copy = malloc (size);

  if (!copy)
    give_reason (why, strerror (ENOMEM));
  else
    memcpy (copy, wide, size);
  return copy;
}

/* The name to open for WIDE, in memory the caller frees, or NULL with the
   reason in WHY.  A path that is MAX_PATH characters or more, made absolute,
   gets the \\?\ prefix (\\?\UNC\ for a network path), which lifts the limit
   and has Windows take the path as it is.  A path that GetFullPathNameW
   cannot resolve is no file to open, so it is reported and not tried as it
   is.  */
static wchar_t *
open_name (const wchar_t *wide, char *why)
{
  static const wchar_t drive_prefix[] = L"\\\\?\\";
  static const wchar_t unc_prefix[] = L"\\\\?\\UNC\\";
  static const wchar_t network_root[] = L"\\\\";
  const wchar_t *prefix = drive_prefix, *rest;
  wchar_t *full, *name;
  size_t prefix_length, rest_length;
  DWORD need, length;

  if (has_namespace_prefix (wide))
    return copy_wide (wide, why);
  need = GetFullPathNameW (wide, 0, NULL, NULL);
  if (need == 0)
    {
      give_system_reason (why, GetLastError ());
      return NULL;
    }
  if (need <= MAX_PATH)
    return copy_wide (wide, why);
  full = malloc ((size_t) need * sizeof *full);
  if (!full)
    {
      give_reason (why, strerror (ENOMEM));
      return NULL;
    }
  length = GetFullPathNameW (wide, need, full, NULL);
  if (length == 0)
    {
      give_system_reason (why, GetLastError ());
      free (full);
      return NULL;
    }
  if (length >= need)
    {
      give_reason (why, "the path changed while it was resolved");
      free (full);
      return NULL;
    }
  rest = full;
  if (has_namespace_prefix (full))
    prefix = L"";
  else if (starts_with (full, network_root))
    {
      prefix = unc_prefix;
      rest = full + wcslen (network_root);
    }
  prefix_length = wcslen (prefix);
  rest_length = wcslen (rest);
  name = malloc ((prefix_length + rest_length + 1) * sizeof *name);
  if (!name)
    give_reason (why, strerror (ENOMEM));
  else
    {
      memcpy (name, prefix, prefix_length * sizeof *name);
      memcpy (name + prefix_length, rest, (rest_length + 1) * sizeof *name);
    }
  free (full);
  return name;
}

/* Open the file at PATH, which is UTF-8, for reading or, for writing, for
   update without truncating it.  On failure return NULL with the reason in
   WHY.  */
static FILE *
open_file (const char *path, int for_writing, char *why)
{
  wchar_t *wide = widen (path, why), *name;
  FILE *f;
  int e;

  if (!wide)
    return NULL;
  name = open_name (wide, why);
  free (wide);
  if (!name)
    return NULL;
  f = _wfopen (name, for_writing ? L"r+b" : L"rb");
  e = errno;
  free (name);
  if (!f)
    give_reason (why, strerror (e));
  return f;
}

#else

static FILE *
open_file (const char *path, int for_writing, char *why)
{
  FILE *f = fopen (path, for_writing ? "r+b" : "rb");

  if (!f)
    give_reason (why, strerror (errno));
  return f;
}

#endif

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
  FILE *f = open_file (path, 0, why);
  unsigned char *data;

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open: %s\n", path, why);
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
  char why[REASON_SIZE];
  FILE *f = open_file (path, 1, why);
  size_t i;
  int e;

  if (!f)
    {
      fprintf (err, "dllpath: %s: cannot open for writing: %s\n", path, why);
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
   checksum.  A checksum the linker wrote that is not the file's is a change
   too, whether or not a slot changed.  A file with nothing changed is not
   opened for writing.  */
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
  dllpath_finish (img);
  if (img->size >= 4 && img->checksum_off <= img->size - 4
      && changed_span (before, img->data, img->checksum_off, 4, &spans[n]))
    n++;
  if (n > 0)
    rc = write_spans (path, img->data, spans, n, err);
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

/* One --replace, or with no PATH one --revert.  */
struct operation
{
  const char *name;
  const char *path;
};

static int
replace (const char *path, const struct operation *ops, size_t n_ops,
         FILE *err)
{
  struct dllpath_image img;
  char msg[DLLPATH_ERROR_SIZE];
  unsigned char *data, *before;
  size_t size, i;
  int rc = 0;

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
  for (i = 0; i < n_ops && rc == 0; i++)
    if ((ops[i].path ? dllpath_replace (&img, ops[i].name, ops[i].path, msg)
                     : dllpath_revert (&img, ops[i].name, msg))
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

/* Add the operation on NAME, with PATH or, for a revert, none, to the N_OPS
   of OPS.  Return 0, or -1 if NAME has an operation already: one DLL gets
   one.  */
static int
add_operation (struct operation *ops, size_t *n_ops, const char *name,
               const char *path, FILE *err)
{
  size_t i;

  for (i = 0; i < *n_ops; i++)
    if (dllpath_name_equal (ops[i].name, name))
      {
        fprintf (err, "dllpath: %s is named by two operations; give each DLL "
                 "one --replace or --revert\n", name);
        return -1;
      }
  ops[*n_ops].name = name;
  ops[*n_ops].path = path;
  (*n_ops)++;
  return 0;
}

/* Run dllpath_cli's arguments, with OPS room for as many operations as they
   can hold.  */
static int
run_arguments (int argc, const char *const *argv, struct operation *ops,
               FILE *out, FILE *err)
{
  const char *file = NULL;
  size_t n_ops = 0;
  int i, listing = 0, options_done = 0;

  for (i = 1; i < argc; i++)
    {
      const char *arg = argv[i];

      if (options_done || arg[0] != '-' || arg[1] != '-')
        {
          if (file)
            {
              fprintf (err, "dllpath: one FILE at a time\n");
              return 2;
            }
          file = arg;
        }
      else if (strcmp (arg, "--") == 0)
        options_done = 1;
      else if (strcmp (arg, "--help") == 0)
        {
          fputs (usage_text, out);
          return 0;
        }
      else if (strcmp (arg, "--version") == 0)
        {
          fprintf (out, "dllpath %s\n", DLLPATH_VERSION);
          return 0;
        }
      else if (strcmp (arg, "--list") == 0)
        listing = 1;
      else if (strcmp (arg, "--replace") == 0)
        {
          if (i + 2 >= argc)
            {
              fprintf (err, "dllpath: --replace takes a NAME and a PATH\n");
              return 2;
            }
          if (add_operation (ops, &n_ops, argv[i + 1], argv[i + 2], err) != 0)
            return 2;
          i += 2;
        }
      else if (strcmp (arg, "--revert") == 0)
        {
          if (i + 1 >= argc)
            {
              fprintf (err, "dllpath: --revert takes a NAME\n");
              return 2;
            }
          if (add_operation (ops, &n_ops, argv[i + 1], NULL, err) != 0)
            return 2;
          i += 1;
        }
      else
        {
          fprintf (err, "dllpath: unknown option %s\n", arg);
          return 2;
        }
    }

  if (!file || listing == (n_ops > 0))
    {
      fputs (usage_text, err);
      return 2;
    }
  return listing ? list (file, out, err) : replace (file, ops, n_ops, err);
}

int
dllpath_cli (int argc, const char *const *argv, FILE *out, FILE *err)
{
  struct operation *ops;
  int rc;

  ops = calloc ((size_t) (argc > 0 ? argc : 1), sizeof *ops);
  if (!ops)
    {
      fprintf (err, "dllpath: out of memory\n");
      return 1;
    }
  rc = run_arguments (argc, argv, ops, out, err);
  free (ops);
  return rc;
}
