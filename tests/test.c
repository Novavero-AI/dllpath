/* dllpath's tests: the parser and the writer on images fixture.c builds,
   the command line on files, and the parser on images mutated at random.

   SPDX-License-Identifier: Apache-2.0 */

/* chmod, utime and stat, which the tests of what the command line writes
   use, are POSIX.  */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "../src/cli.h"
#include "../src/pe.h"
#include "fixture.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <wchar.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <utime.h>
#endif

static int failures;
static const char *current_test;

/* The size of a section header in the section table.  */
#define SECTION_HEADER_SIZE 40

#define CHECK(cond)                                                          \
  do                                                                         \
    {                                                                        \
      if (!(cond))                                                           \
        {                                                                    \
          fprintf (stderr, "FAIL %s, line %d: %s\n", current_test, __LINE__, \
                   #cond);                                                   \
          failures++;                                                        \
        }                                                                    \
    }                                                                        \
  while (0)

static const char *const two_statics[] = { "mylib.dll", "KERNEL32.dll" };
static const char *const one_delayed[] = { "delayed.dll" };
static const char *const one_short[] = { "a.dll" };

#define LIB_PATH "C:\\nix\\store\\0123456789abcdfghijklmnpqrsvwxyz-mylib\\bin\\mylib.dll"
#define DELAYED_PATH "C:\\nix\\store\\0123456789abcdfghijklmnpqrsvwxyz-dl\\bin\\delayed.dll"

static struct fixture
standard (void)
{
  struct fixture fx;

  memset (&fx, 0, sizeof fx);
  fx.statics = two_statics;
  fx.n_statics = 2;
  fx.delayed = one_delayed;
  fx.n_delayed = 1;
  fx.with_section = 1;
  fx.checksum = 1;
  return fx;
}

static const struct dllpath_import *
find (const struct dllpath_image *img, const char *original)
{
  size_t i;

  for (i = 0; i < img->n_imports; i++)
    if (img->imports[i].original
        && strcmp (img->imports[i].original, original) == 0)
      return &img->imports[i];
  return NULL;
}

/* Whether A and B differ only inside the slot at SLOT_OFF and the checksum
   field.  */
static int
differs_only_in (const unsigned char *a, const unsigned char *b, size_t size,
                 size_t slot_off, size_t slot_size, size_t checksum_off)
{
  size_t i;

  for (i = 0; i < size; i++)
    {
      if (i >= slot_off && i < slot_off + slot_size)
        continue;
      if (i >= checksum_off && i < checksum_off + 4)
        continue;
      if (a[i] != b[i])
        return 0;
    }
  return 1;
}

static uint32_t
read32 (const unsigned char *p)
{
  return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16)
         | ((uint32_t) p[3] << 24);
}

static void
test_parse (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  current_test = "parse";
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (img.has_section);
  CHECK (img.slot_size == 301);
  CHECK (img.n_imports == 3);
  CHECK (find (&img, "mylib.dll") != NULL);
  CHECK (find (&img, "KERNEL32.dll") != NULL);
  CHECK (find (&img, "delayed.dll") != NULL
         && find (&img, "delayed.dll")->kind == DLLPATH_DELAYED);
  CHECK (find (&img, "mylib.dll") != NULL
         && find (&img, "mylib.dll")->kind == DLLPATH_STATIC);
  dllpath_free (&img);
  free (data);
}

/* The entries of each group may come in any order: an import is paired with
   its entry by its descriptor's address.  */
static void
test_entry_order (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, i;

  current_test = "entry order";
  fx.reverse_entries = 1;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (img.n_imports == 3);
  for (i = 0; i < img.n_imports; i++)
    CHECK (img.imports[i].slotted);
  CHECK (find (&img, "mylib.dll") != NULL);
  CHECK (find (&img, "KERNEL32.dll") != NULL);
  CHECK (find (&img, "delayed.dll") != NULL);
  CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
  CHECK (dllpath_replace (&img, "delayed.dll", DELAYED_PATH, err) == 1);
  dllpath_free (&img);
  free (data);
}

/* More imports than the array starts with, in each table.  */
static void
test_many_imports (void)
{
  enum { PER_TABLE = 40, NAME_SIZE = 16 };
  char names[2 * PER_TABLE][NAME_SIZE];
  const char *statics[PER_TABLE], *delayed[PER_TABLE];
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, i;

  current_test = "many imports";
  for (i = 0; i < 2 * PER_TABLE; i++)
    {
      snprintf (names[i], NAME_SIZE, "lib%02lu.dll", (unsigned long) i);
      if (i < PER_TABLE)
        statics[i] = names[i];
      else
        delayed[i - PER_TABLE] = names[i];
    }
  fx.statics = statics;
  fx.n_statics = PER_TABLE;
  fx.delayed = delayed;
  fx.n_delayed = PER_TABLE;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (img.n_imports == 2 * PER_TABLE);
  for (i = 0; i < 2 * PER_TABLE; i++)
    {
      const struct dllpath_import *imp = find (&img, names[i]);

      CHECK (imp != NULL);
      CHECK (imp && imp->kind == (i < PER_TABLE ? DLLPATH_STATIC
                                                : DLLPATH_DELAYED));
    }
  dllpath_free (&img);
  free (data);
}

static void
test_replace (int pe32, const char *name, const char *path)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  const struct dllpath_import *imp;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data, *before;
  size_t size, i;

  current_test = pe32 ? "replace, PE32" : "replace, PE32+";
  fx.pe32 = pe32;
  data = fixture_build (&fx, &size);
  before = xmalloc (size);
  memcpy (before, data, size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_replace (&img, name, path, err) == 1);
  dllpath_finish (&img);
  imp = find (&img, name);
  CHECK (imp != NULL);
  if (imp)
    {
      const char *now = dllpath_current (&img, imp);

      CHECK (strlen (now) == strlen (path));
      for (i = 0; i < strlen (path); i++)
        CHECK (now[i] == (path[i] == '/' ? '\\' : path[i]));
      for (i = strlen (path); i < img.slot_size; i++)
        CHECK (data[imp->name_off + i] == 0);
      CHECK (differs_only_in (before, data, size, imp->name_off,
                              img.slot_size, img.checksum_off));
    }
  CHECK (read32 (data + img.checksum_off)
         == dllpath_checksum (data, size, img.checksum_off));
  CHECK (read32 (data + img.checksum_off)
         != read32 (before + img.checksum_off));
  dllpath_free (&img);

  /* The rewritten file parses again, and remembers the name.  */
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (find (&img, name) != NULL);
  dllpath_free (&img);
  free (before);
  free (data);
}

static void
test_rewrite (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *once, *twice, *shorter;
  size_t size;

  current_test = "rewrite";
  once = fixture_build (&fx, &size);
  twice = fixture_build (&fx, &size);
  shorter = fixture_build (&fx, &size);

  /* Writing a path twice gives the bytes writing it once gives.  */
  CHECK (dllpath_parse (&img, once, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (dllpath_parse (&img, twice, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (dllpath_parse (&img, twice, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (memcmp (once, twice, size) == 0);

  /* A long path, then a short one, gives what the short one alone does.  */
  CHECK (dllpath_parse (&img, once, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", "C:\\s\\mylib.dll", err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (dllpath_parse (&img, shorter, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", "C:\\s\\mylib.dll", err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (memcmp (once, shorter, size) == 0);

  free (once);
  free (twice);
  free (shorter);
}

/* Each form of absolute path dllpath writes, slashes turned to
   backslashes.  */
static void
test_path_forms (void)
{
  static const char *const forms[][2] = {
    { "C:\\x\\mylib.dll", "C:\\x\\mylib.dll" },
    { "D:/x/MYLIB.DLL", "D:\\x\\MYLIB.DLL" },
    { "C:/nix/store/x-mylib/bin/mylib.dll",
      "C:\\nix\\store\\x-mylib\\bin\\mylib.dll" },
    { "C:\\nix/store\\x-mylib/bin\\mylib.dll",
      "C:\\nix\\store\\x-mylib\\bin\\mylib.dll" },
    { "C:/mylib.dll", "C:\\mylib.dll" },
    { "c:\\.x\\a.b\\x..y\\mylib.dll", "c:\\.x\\a.b\\x..y\\mylib.dll" },
  };
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, i;

  current_test = "path forms";
  for (i = 0; i < sizeof forms / sizeof forms[0]; i++)
    {
      const struct dllpath_import *imp;

      data = fixture_build (&fx, &size);
      CHECK (dllpath_parse (&img, data, size, err) == 0);
      CHECK (dllpath_replace (&img, "mylib.dll", forms[i][0], err) == 1);
      dllpath_finish (&img);
      dllpath_free (&img);
      /* It parses again, with the path in the slot.  */
      CHECK (dllpath_parse (&img, data, size, err) == 0);
      imp = find (&img, "mylib.dll");
      CHECK (imp && strcmp (dllpath_current (&img, imp), forms[i][1]) == 0);
      dllpath_free (&img);
      free (data);
    }
}

/* Reverting gives back the bytes the linker wrote, whatever was written
   before and however the name is spelled.  */
static void
test_revert (void)
{
  static const char *const paths[] = { LIB_PATH, "C:\\s\\mylib.dll" };
  static const char *const spellings[] = { "mylib.dll", "MYLIB.DLL" };
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *pristine, *data;
  size_t size, p, s;

  current_test = "revert";
  pristine = fixture_build (&fx, &size);
  for (p = 0; p < sizeof paths / sizeof paths[0]; p++)
    for (s = 0; s < sizeof spellings / sizeof spellings[0]; s++)
      {
        data = fixture_build (&fx, &size);
        CHECK (dllpath_parse (&img, data, size, err) == 0);
        CHECK (dllpath_replace (&img, "mylib.dll", paths[p], err) == 1);
        CHECK (dllpath_replace (&img, "delayed.dll", DELAYED_PATH, err) == 1);
        dllpath_finish (&img);
        dllpath_free (&img);
        CHECK (memcmp (data, pristine, size) != 0);

        CHECK (dllpath_parse (&img, data, size, err) == 0);
        CHECK (dllpath_revert (&img, spellings[s], err) == 1);
        /* One reverted, one not: not yet the linked file.  */
        dllpath_finish (&img);
        CHECK (memcmp (data, pristine, size) != 0);
        CHECK (dllpath_revert (&img, "delayed.dll", err) == 1);
        dllpath_finish (&img);
        dllpath_free (&img);
        CHECK (memcmp (data, pristine, size) == 0);
        free (data);
      }

  /* Reverting a file never written changes nothing.  */
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_revert (&img, "mylib.dll", err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (memcmp (data, pristine, size) == 0);
  free (data);
  free (pristine);
}

/* A slot may hold a path with the \\?\ prefix, which another tool wrote:
   dllpath reads it as the path it is, and a revert gives back the name.  */
static void
test_prefixed_slot (void)
{
  static const char prefixed[] = "\\\\?\\C:\\s\\mylib.dll";
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *pristine, *data;
  const struct dllpath_import *imp;
  size_t size;

  current_test = "prefixed slot";
  pristine = fixture_build (&fx, &size);
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  imp = find (&img, "mylib.dll");
  CHECK (imp != NULL);
  if (imp)
    memcpy (data + imp->name_off, prefixed, sizeof prefixed);
  dllpath_free (&img);

  CHECK (dllpath_parse (&img, data, size, err) == 0);
  imp = find (&img, "mylib.dll");
  CHECK (imp && strcmp (dllpath_current (&img, imp), prefixed) == 0);
  CHECK (dllpath_revert (&img, "mylib.dll", err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (memcmp (data, pristine, size) == 0);
  free (data);
  free (pristine);
}

/* dllpath_revert refuses NAME with a message holding WANT.  */
static void
expect_revert_refusal (struct fixture *fx, const char *name,
                       const char *want)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  data = fixture_build (fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_revert (&img, name, err) == -1);
  if (!strstr (err, want))
    {
      fprintf (stderr, "FAIL %s: wanted \"%s\" in \"%s\"\n", current_test,
               want, err);
      failures++;
    }
  dllpath_free (&img);
  free (data);
}

static void
test_revert_refusals (void)
{
  struct fixture fx = standard ();

  current_test = "revert refusals";
  expect_revert_refusal (&fx, "absent.dll", "imports no DLL named absent.dll");
  fx.cert = CERT_SIGNED;
  expect_revert_refusal (&fx, "mylib.dll", "the file is signed");
  fx = standard ();
  fx.with_section = 0;
  expect_revert_refusal (&fx, "mylib.dll", "has no .dllpath section");
}

/* dllpath_replace refuses PATH for NAME with a message holding WANT, and
   changes nothing.  */
static void
expect_refusal (struct fixture *fx, const char *name, const char *path,
                const char *want)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data, *before;
  size_t size;

  data = fixture_build (fx, &size);
  before = xmalloc (size);
  memcpy (before, data, size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_replace (&img, name, path, err) == -1);
  if (!strstr (err, want))
    {
      fprintf (stderr, "FAIL %s: wanted \"%s\" in \"%s\"\n", current_test,
               want, err);
      failures++;
    }
  CHECK (memcmp (data, before, size) == 0);
  dllpath_free (&img);
  free (before);
  free (data);
}

static void
test_refusals (void)
{
  struct fixture fx = standard ();
  char long_path[400];
  size_t i;

  current_test = "refusals";
  /* Every path Windows would resolve against the current directory or
     drive, and so not where the program is: relative, rooted on the
     current drive, relative to a drive's current directory.  A bare name
     is no path either: --revert writes that.  */
  {
    static const char *const relative[] = {
      "", "mylib.dll", "lib\\mylib.dll", "..\\deps/v1/mylib.dll",
      ".\\mylib.dll", "\\nix\\store\\x-mylib\\bin\\mylib.dll",
      "C:mylib.dll", "\\\\server\\share\\mylib.dll"
    };

    for (i = 0; i < sizeof relative / sizeof relative[0]; i++)
      expect_refusal (&fx, "mylib.dll", relative[i],
                      "not an absolute path with a drive letter");
  }
  /* The prefix, in either spelling and before or after the path forms
     above, is refused: a path within the loader's limit does not need it,
     and a name behind it is not read the way the loader reads one.  */
  expect_refusal (&fx, "mylib.dll", "\\\\?\\C:\\x\\mylib.dll",
                  "starts with the \\\\?\\ prefix");
  expect_refusal (&fx, "mylib.dll", "//?/C:/x/mylib.dll",
                  "starts with the \\\\?\\ prefix");
  expect_refusal (&fx, "mylib.dll", "\\\\?\\lib\\mylib.dll",
                  "starts with the \\\\?\\ prefix");
  /* A path with a "." or ".." component, two separators in a row or a
     separator at its end is refused, naming the path, whichever separator
     it uses.  */
  expect_refusal (&fx, "mylib.dll", "C:\\x\\..\\mylib.dll",
                  "C:\\x\\..\\mylib.dll has a . or .. component");
  expect_refusal (&fx, "mylib.dll", "C:/x/./mylib.dll",
                  "C:\\x\\.\\mylib.dll has a . or .. component");
  expect_refusal (&fx, "mylib.dll", "C:/x/y/..",
                  "C:\\x\\y\\.. has a . or .. component");
  expect_refusal (&fx, "mylib.dll", "C:\\x\\\\mylib.dll",
                  "C:\\x\\\\mylib.dll has two separators in a row");
  expect_refusal (&fx, "mylib.dll", "C:/x//mylib.dll",
                  "C:\\x\\\\mylib.dll has two separators in a row");
  expect_refusal (&fx, "mylib.dll", "C:\\x/\\mylib.dll",
                  "has two separators in a row");
  expect_refusal (&fx, "mylib.dll", "C:\\\\mylib.dll",
                  "has two separators in a row");
  /* A component that ends in a period or a space is refused: Windows drops
     it, so the loader would open another file.  */
  expect_refusal (&fx, "mylib.dll", "C:/nix/store/x-mylib./bin/mylib.dll",
                  "C:\\nix\\store\\x-mylib.\\bin\\mylib.dll has a component "
                  "that ends in a period or a space");
  expect_refusal (&fx, "mylib.dll", "C:\\x\\...\\mylib.dll",
                  "ends in a period or a space");
  expect_refusal (&fx, "mylib.dll", "C:\\x \\mylib.dll",
                  "ends in a period or a space");
  expect_refusal (&fx, "mylib.dll", "C:\\x\\mylib.dll\\",
                  "C:\\x\\mylib.dll\\ ends in a separator");
  expect_refusal (&fx, "mylib.dll", "C:/x/mylib.dll/",
                  "C:\\x\\mylib.dll\\ ends in a separator");
  expect_refusal (&fx, "mylib.dll", "C:/",
                  "C:\\ ends in a separator");
  expect_refusal (&fx, "mylib.dll", "C:\\nix\\store\\x\\other.dll",
                  "does not end in mylib.dll");
  expect_refusal (&fx, "mylib.dll", "C:\\a:b\\mylib.dll",
                  "Windows does not allow");
  expect_refusal (&fx, "mylib.dll", "C:\\nix\\st?re\\mylib.dll",
                  "Windows does not allow");
  expect_refusal (&fx, "absent.dll", "C:\\x\\absent.dll",
                  "imports no DLL named absent.dll");

  /* A character outside ASCII, as UTF-8 or as one byte, is named by its
     path.  */
  expect_refusal (&fx, "mylib.dll", "C:\\caf\xc3\xa9\\mylib.dll",
                  "caf\xc3\xa9\\mylib.dll is not plain ASCII");
  expect_refusal (&fx, "mylib.dll", "C:\\caf\xe9\\mylib.dll",
                  "is not plain ASCII");

  /* A path that does not fit its slot.  */
  fx.slot_size = 64;
  current_test = "refusals, slot";
  expect_refusal (&fx, "mylib.dll", LIB_PATH, "does not fit its slot of 64");

  /* A path past the loader's limit, in a slot it would fit.  */
  fx.slot_size = 400;
  strcpy (long_path, "C:\\");
  for (i = strlen (long_path); i < 300; i++)
    long_path[i] = 'x';
  strcpy (long_path + i, "\\mylib.dll");
  current_test = "refusals, limit";
  expect_refusal (&fx, "mylib.dll", long_path, "past the loader's limit");

  /* A signed file.  */
  fx = standard ();
  fx.cert = CERT_SIGNED;
  current_test = "refusals, signed";
  expect_refusal (&fx, "mylib.dll", LIB_PATH, "the file is signed");

  /* A file linked without the section.  */
  fx = standard ();
  fx.with_section = 0;
  current_test = "refusals, no section";
  expect_refusal (&fx, "mylib.dll", LIB_PATH, "has no .dllpath section");
}

/* Write into PATH, which holds LEN + 1 bytes, the path of LEN characters
   that ends in mylib.dll: C:\xxx...\mylib.dll.  LEN is at least 13.  */
static void
make_path (char *path, size_t len)
{
  size_t filler = len - strlen ("C:\\") - strlen ("\\mylib.dll");

  strcpy (path, "C:\\");
  memset (path + strlen (path), 'x', filler);
  strcpy (path + strlen ("C:\\") + filler, "\\mylib.dll");
}

/* dllpath_replace takes PATH for mylib.dll into an image with slots of
   SLOT_SIZE bytes, and the image parses again with the path in its slot.  */
static void
expect_fits (uint32_t slot_size, const char *path)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  const struct dllpath_import *imp;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  fx.slot_size = slot_size;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", path, err) == 1);
  dllpath_finish (&img);
  dllpath_free (&img);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  imp = find (&img, "mylib.dll");
  CHECK (imp && strcmp (dllpath_current (&img, imp), path) == 0);
  dllpath_free (&img);
  free (data);
}

/* The loader takes an import name of DLLPATH_LOADER_LIMIT bytes with its NUL,
   and a slot holds a name of its size with the NUL: one byte more is refused
   in each.  */
static void
test_length_limits (void)
{
  char path[DLLPATH_LOADER_LIMIT + 8];
  struct fixture fx = standard ();
  size_t len;

  current_test = "length limits";
  /* 259 and 260 bytes with the NUL fit the loader; 261 do not.  */
  fx.slot_size = 301;
  for (len = DLLPATH_LOADER_LIMIT - 2; len <= DLLPATH_LOADER_LIMIT; len++)
    {
      make_path (path, len);
      if (len + 1 <= DLLPATH_LOADER_LIMIT)
        expect_fits (301, path);
      else
        expect_refusal (&fx, "mylib.dll", path, "past the loader's limit");
    }

  /* In a slot of 64 bytes, 63 characters and the NUL fit, 64 do not.  */
  fx.slot_size = 64;
  for (len = 62; len <= 64; len++)
    {
      make_path (path, len);
      if (len + 1 <= 64)
        expect_fits (64, path);
      else
        expect_refusal (&fx, "mylib.dll", path, "does not fit its slot of 64");
    }
}

static void
test_no_section (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, i;

  current_test = "no section";
  fx.with_section = 0;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (!img.has_section);
  CHECK (img.n_imports == 3);
  for (i = 0; i < img.n_imports; i++)
    CHECK (!img.imports[i].slotted);
  dllpath_free (&img);
  free (data);
}

/* The PE checksum by binutils' algorithm, which Microsoft does not document:
   the 16-bit words of the file, an odd last byte as a word of its own, the
   checksum field taken as zero, added in turn with the carry out of 16 bits
   folded back in after each, and the size of the file added to the result.
   Written plainly and apart from dllpath_checksum, so that a mistake in
   either shows against the other.  FIELD is not more than SIZE - 4.  */
static uint32_t
reference_checksum (const unsigned char *data, size_t size, size_t field)
{
  size_t words = (size + 1) / 2, i;
  unsigned char *image = xcalloc (2 * words, 1);
  uint32_t sum = 0;

  memcpy (image, data, size);
  memset (image + field, 0, 4);
  for (i = 0; i < words; i++)
    {
      sum += (uint32_t) image[2 * i] | ((uint32_t) image[2 * i + 1] << 8);
      sum = (sum & 0xffff) + (sum >> 16);
    }
  sum = (sum & 0xffff) + (sum >> 16);
  free (image);
  return sum + (uint32_t) size;
}

/* The checksum of buffers of every size and field offset, even and odd,
   agrees with the reference: a field that straddles two words, an odd last
   byte, and a sum whose carries reach past 16 bits.  */
static void
test_checksum_reference (void)
{
  static const size_t big_sizes[] = { 600000, 600001 };
  uint32_t state = 777;
  size_t round, i;

  current_test = "checksum against the reference";
  for (round = 0; round < 4000; round++)
    {
      size_t size = 4 + round % 61, field;
      unsigned char data[64];

      for (i = 0; i < size; i++)
        {
          state = state * 1103515245u + 12345u;
          data[i] = (unsigned char) (state >> 16);
        }
      field = (round / 7) % (size - 3);
      CHECK (dllpath_checksum (data, size, field)
             == reference_checksum (data, size, field));
    }
  for (i = 0; i < sizeof big_sizes / sizeof big_sizes[0]; i++)
    {
      size_t size = big_sizes[i], at, field;
      unsigned char *data = xmalloc (size);

      for (at = 0; at < size; at++)
        {
          state = state * 1103515245u + 12345u;
          data[at] = (unsigned char) (state >> 16);
        }
      for (field = 200; field < 204; field++)
        CHECK (dllpath_checksum (data, size, field)
               == reference_checksum (data, size, field));
      memset (data, 0xff, size);
      CHECK (dllpath_checksum (data, size, 201)
             == reference_checksum (data, size, 201));
      memset (data, 0, size);
      CHECK (dllpath_checksum (data, size, 201)
             == reference_checksum (data, size, 201));
      free (data);
    }
}

/* An image whose e_lfanew is even and one whose is odd, which puts the
   checksum field off a word boundary, hold the reference checksum after a
   write replaces the one the field held.  */
static void
test_checksum_alignment (void)
{
  static const uint32_t offsets[] = { 0x80, 0x81 };
  size_t i;

  current_test = "checksum alignment";
  for (i = 0; i < sizeof offsets / sizeof offsets[0]; i++)
    {
      struct fixture fx = standard ();
      struct dllpath_image img;
      char err[DLLPATH_ERROR_SIZE];
      unsigned char *data;
      size_t size;
      uint32_t before;

      fx.pe_offset = offsets[i];
      data = fixture_build (&fx, &size);
      CHECK (dllpath_parse (&img, data, size, err) == 0);
      CHECK (img.checksum_off % 2 == i);
      before = read32 (data + img.checksum_off);
      CHECK (before != 0);
      CHECK (before == reference_checksum (data, size, img.checksum_off));

      CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
      dllpath_finish (&img);
      CHECK (read32 (data + img.checksum_off) != before);
      CHECK (read32 (data + img.checksum_off)
             == reference_checksum (data, size, img.checksum_off));
      dllpath_free (&img);
      free (data);
    }
}

static void
test_checksum_kept_zero (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  current_test = "checksum kept zero";
  fx.checksum = 0;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
  dllpath_finish (&img);
  CHECK (read32 (data + img.checksum_off) == 0);
  dllpath_free (&img);
  free (data);
}

/* dllpath_parse refuses the image FX builds with a message holding WANT.  */
static void
expect_image_refused (const struct fixture *fx, const char *want)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  data = fixture_build (fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == -1);
  if (!strstr (err, want))
    {
      fprintf (stderr, "FAIL %s, fault %d: wanted \"%s\" in \"%s\"\n",
               current_test, (int) fx->fault, want, err);
      failures++;
    }
  free (data);
}

static void
expect_parse_error (enum fixture_fault fault, const char *want)
{
  struct fixture fx = standard ();

  fx.fault = fault;
  expect_image_refused (&fx, want);
}

static void
test_faults (void)
{
  current_test = "faults";
  expect_parse_error (FAULT_SLOT_RVA, "but the descriptor names");
  expect_parse_error (FAULT_DESC_RVA, "which the static import table does "
                      "not have");
  expect_parse_error (FAULT_VERSION_2, "format version 2");
  expect_parse_error (FAULT_NAME_MISMATCH, "linked as other.dll");
  expect_parse_error (FAULT_MISSING_ENTRY, "has no slot");
  expect_parse_error (FAULT_DUPLICATE_ENTRY, "twice");
  expect_parse_error (FAULT_UNTERMINATED, "no name that ends inside it");
  expect_parse_error (FAULT_SLOT_PAST_END, "does not fit in its section");
  expect_parse_error (FAULT_SECTION_PTR_PAST_END, "section is truncated");
}

/* A 32-bit image's delay import descriptor may hold virtual addresses, an
   image base above the RVAs, where its RVA attribute is clear; a 64-bit
   image's holds RVAs whatever the attribute says, since 32 bits cannot hold
   an address there.  */
static void
test_delay_virtual_addresses (void)
{
  int pe32;

  current_test = "delay import descriptors in the virtual address form";
  for (pe32 = 0; pe32 <= 1; pe32++)
    {
      struct fixture fx = standard ();
      struct dllpath_image img;
      const struct dllpath_import *imp;
      char err[DLLPATH_ERROR_SIZE];
      unsigned char *data;
      size_t size;

      fx.pe32 = pe32;
      fx.delay_va = 1;
      data = fixture_build (&fx, &size);
      CHECK (dllpath_parse (&img, data, size, err) == 0);
      CHECK (img.n_imports == 3);
      imp = find (&img, "delayed.dll");
      CHECK (imp && imp->kind == DLLPATH_DELAYED && imp->slotted);
      CHECK (dllpath_replace (&img, "delayed.dll", DELAYED_PATH, err) == 1);
      CHECK (imp && strcmp (dllpath_current (&img, imp), DELAYED_PATH) == 0);
      dllpath_free (&img);
      free (data);
    }
}

/* A fault in a delay import descriptor is named as the delay import
   table's.  */
static void
test_delay_faults (void)
{
  struct fixture fx = standard ();

  current_test = "delay faults";
  expect_parse_error (FAULT_DELAY_NAME_UNREADABLE,
                      "the delayed import descriptor at 0x");
  expect_parse_error (FAULT_DELAY_NAME_UNREADABLE,
                      "names no readable DLL name");
  fx.pe32 = 1;
  fx.delay_va = 1;
  fx.fault = FAULT_DELAY_VA_BELOW_BASE;
  expect_image_refused (&fx, "names an address below the image base");
}

/* The image is signed where its certificate table has a size, whatever its
   offset says, and a signed image is not written.  */
static void
test_signed_detection (void)
{
  static const struct
  {
    enum fixture_certificate cert;
    int is_signed;
  } cases[] = { { CERT_NONE, 0 },
                { CERT_SIGNED, 1 },
                { CERT_OFFSET_ONLY, 0 },
                { CERT_SIZE_ONLY, 1 } };
  size_t i;

  current_test = "signed detection";
  for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
    {
      struct fixture fx = standard ();
      struct dllpath_image img;
      char err[DLLPATH_ERROR_SIZE];
      unsigned char *data;
      size_t size;

      fx.cert = cases[i].cert;
      data = fixture_build (&fx, &size);
      CHECK (dllpath_parse (&img, data, size, err) == 0);
      CHECK (img.is_signed == cases[i].is_signed);
      CHECK ((dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1)
             == !cases[i].is_signed);
      CHECK ((dllpath_revert (&img, "mylib.dll", err) == 1)
             == !cases[i].is_signed);
      dllpath_free (&img);
      free (data);
    }
}

/* The import table ends at the first descriptor with no Name or no
   FirstThunk, as the loader reads it.  */
static void
test_import_table_end (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size;

  current_test = "import table end";
  fx.fault = FAULT_TERMINATOR_NAME_ONLY;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  CHECK (img.n_imports == 3);
  dllpath_free (&img);
  free (data);

  fx = standard ();
  fx.with_section = 0;
  fx.fault = FAULT_FIRST_THUNK_ZERO;
  data = fixture_build (&fx, &size);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  /* The first static import and the delayed one: the table ends at the
     second descriptor.  */
  CHECK (img.n_imports == 2);
  CHECK (img.n_imports == 2 && img.imports[0].kind == DLLPATH_STATIC
         && img.imports[1].kind == DLLPATH_DELAYED);
  dllpath_free (&img);
  free (data);
}

/* A slot holds its name and then zeros, and no two slots share a byte, so
   that writing a slot changes nothing but that slot.  */
static void
test_slot_extent (void)
{
  struct fixture fx = standard ();

  current_test = "slot extent";
  expect_parse_error (FAULT_PADDING_DIRTY, "holds data after its name");
  expect_parse_error (FAULT_SLOTS_OVERLAP, "the slots of mylib.dll and "
                      "lib.dll overlap");

  /* The section says a slot is larger than the linker reserved, so the zeros
     it expects run into the data that follows.  */
  fx.n_statics = 1;
  fx.n_delayed = 0;
  fx.section_slot_size = 301 + 40;
  expect_image_refused (&fx, "holds data after its name");
}

/* The .dllpath section's header and entries that are cut short or say what
   cannot be, and a second section of the name.  */
static void
test_section_faults (void)
{
  struct fixture fx = standard ();

  current_test = "section faults";
  expect_parse_error (FAULT_SECTION_SHORT, "the .dllpath section is "
                      "truncated");
  expect_parse_error (FAULT_COUNTS_TOO_BIG, "the .dllpath section is "
                      "truncated");
  expect_parse_error (FAULT_DELAYED_COUNT_TOO_BIG, "the .dllpath section is "
                      "truncated");
  expect_parse_error (FAULT_NAME_MISSING, "name of entry 2 is missing or "
                      "malformed");
  expect_parse_error (FAULT_TWO_SECTIONS, "two .dllpath sections");

  /* A slot size below 2 or above 65536 is out of range; those at the ends
     of the range pass that check and meet the next.  */
  fx.section_slot_size = 1;
  expect_image_refused (&fx, "a slot size of 1");
  fx.section_slot_size = 65537;
  expect_image_refused (&fx, "a slot size of 65537");
  fx.section_slot_size = 2;
  expect_image_refused (&fx, "holds no name that ends inside it");
  fx.section_slot_size = 65536;
  expect_image_refused (&fx, "does not fit in its section");
}

/* A table whose descriptors end with no terminator: it never ends, or its
   section does.  */
static void
test_table_faults (void)
{
  struct fixture fx = standard ();

  current_test = "table faults";
  expect_parse_error (FAULT_NO_TERMINATOR, "the import table has no end");
  expect_parse_error (FAULT_NAME_TOO_LONG, "the static import descriptor at "
                      "0x");
  expect_parse_error (FAULT_NAME_TOO_LONG, "does not end within 65536 bytes");
  expect_parse_error (FAULT_STATIC_TABLE_RUNS_OUT,
                      "the import table runs out of its section");
  expect_parse_error (FAULT_DELAY_TABLE_RUNS_OUT,
                      "the delay import table runs out of its section");
  /* Without a section, the table is all there is to refuse the file.  */
  fx.with_section = 0;
  fx.fault = FAULT_STATIC_TABLE_RUNS_OUT;
  expect_image_refused (&fx, "the import table runs out of its section");
}

static void
put_16 (unsigned char *data, size_t off, uint32_t value)
{
  data[off] = (unsigned char) value;
  data[off + 1] = (unsigned char) (value >> 8);
}

static void
put_32 (unsigned char *data, size_t off, uint32_t value)
{
  put_16 (data, off, value & 0xffff);
  put_16 (data, off + 2, value >> 16);
}

/* dllpath_parse refuses the SIZE bytes at DATA with a message holding
   WANT.  */
static void
expect_data_refused (unsigned char *data, size_t size, const char *want)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];

  CHECK (dllpath_parse (&img, data, size, err) == -1);
  if (!strstr (err, want))
    {
      fprintf (stderr, "FAIL %s: wanted \"%s\" in \"%s\"\n", current_test,
               want, err);
      failures++;
    }
}

/* The headers, cut short or saying what cannot be: a truncated optional
   header, a truncated section table, a magic that is neither PE32's nor
   PE32+'s, and a PE signature past the end.  */
static void
test_header_faults (void)
{
  int pe32;

  current_test = "header faults";
  for (pe32 = 0; pe32 <= 1; pe32++)
    {
      struct fixture fx = standard ();
      unsigned char *data;
      size_t size, pe, opt, sec, opt_size, n_sections;

      fx.pe32 = pe32;
      data = fixture_build (&fx, &size);
      pe = read32 (data + 0x3c);
      opt = pe + 24;
      opt_size = (size_t) (data[pe + 20] | (data[pe + 21] << 8));
      n_sections = (size_t) (data[pe + 6] | (data[pe + 7] << 8));
      sec = opt + opt_size;

      /* The file ends inside the optional header.  */
      expect_data_refused (data, opt + 10, "the optional header is "
                           "truncated");
      /* The optional header's size says it ends before its fixed fields
         do, or before its magic does.  */
      put_16 (data, pe + 20, pe32 ? 90 : 100);
      expect_data_refused (data, size, "the optional header is truncated");
      put_16 (data, pe + 20, 1);
      expect_data_refused (data, size, "the optional header is truncated");
      put_16 (data, pe + 20, (uint32_t) opt_size);

      put_16 (data, opt, 0x107);
      expect_data_refused (data, size, "unknown optional header magic "
                           "0x107");
      put_16 (data, opt, pe32 ? 0x10b : 0x20b);

      /* The file ends inside the section table, or the table counts more
         sections than the file holds but not more than the loader accepts.  */
      expect_data_refused (data, sec + 50, "the section table is truncated");
      CHECK (size < sec + DLLPATH_MAX_SECTIONS * SECTION_HEADER_SIZE);
      put_16 (data, pe + 6, DLLPATH_MAX_SECTIONS);
      expect_data_refused (data, size, "the section table is truncated");

      /* More sections than the loader accepts, whether the file holds their
         headers or not.  */
      put_16 (data, pe + 6, DLLPATH_MAX_SECTIONS + 1);
      expect_data_refused (data, size, "the file has 97 sections, and the "
                           "Windows loader accepts at most 96");
      put_16 (data, pe + 6, 0x7fff);
      expect_data_refused (data, size, "the file has 32767 sections");
      put_16 (data, pe + 6, (uint32_t) n_sections);

      put_32 (data, 0x3c, (uint32_t) size);
      expect_data_refused (data, size, "no PE signature");
      put_32 (data, 0x3c, (uint32_t) pe);
      free (data);
    }
}

static void
test_not_pe (void)
{
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char junk[256];

  current_test = "not PE";
  memset (junk, 0x41, sizeof junk);
  CHECK (dllpath_parse (&img, junk, sizeof junk, err) == -1);
  CHECK (strstr (err, "no MZ header") != NULL);
  CHECK (dllpath_parse (&img, junk, 0, err) == -1);
}

static int
write_bytes (const char *path, const unsigned char *data, size_t size)
{
  FILE *f = fopen (path, "wb");

  if (!f)
    return -1;
  if (fwrite (data, 1, size, f) != size)
    {
      fclose (f);
      return -1;
    }
  return fclose (f);
}

/* Open the scratch file PATH to write and read back, or end the test run:
   none of the command line's output could be checked without it.  */
static FILE *
open_scratch (const char *path)
{
  FILE *f = fopen (path, "w+b");

  if (!f)
    {
      fprintf (stderr, "cannot open %s\n", path);
      exit (EXIT_FAILURE);
    }
  return f;
}

/* What the last run of the command line wrote to its error stream.  */
static char run_err[4096];

/* Read the scratch file F from its start into BUF, which holds SIZE bytes,
   as a string.  */
static void
read_back (FILE *f, char *buf, size_t size)
{
  size_t n = 0;

  if (fseek (f, 0, SEEK_SET) != 0)
    {
      fprintf (stderr, "FAIL %s: cannot rewind the output\n", current_test);
      failures++;
    }
  else
    n = fread (buf, 1, size - 1, f);
  buf[n] = 0;
}

/* Run the command line with ARGV, writing its output to O, and return its
   exit status with its error messages in run_err.  */
static int
run_to (FILE *o, int argc, const char **argv)
{
  FILE *e = open_scratch ("t-err.txt");
  int rc;

  rc = dllpath_cli (argc, argv, o, e);
  read_back (e, run_err, sizeof run_err);
  fclose (e);
  remove ("t-err.txt");
  return rc;
}

/* Run the command line with ARGV, and return its exit status with its
   output in OUT and its error messages in run_err.  */
static int
run (int argc, const char **argv, char *out, size_t out_size)
{
  FILE *o = open_scratch ("t-out.txt");
  int rc;

  rc = run_to (o, argc, argv);
  read_back (o, out, out_size);
  fclose (o);
  remove ("t-out.txt");
  return rc;
}

/* Whether the file at PATH holds exactly the SIZE bytes of DATA.  */
static int
file_holds (const char *path, const unsigned char *data, size_t size)
{
  FILE *f = fopen (path, "rb");
  unsigned char *back = xmalloc (size + 1);
  int same;

  same = f && fread (back, 1, size + 1, f) == size
         && memcmp (back, data, size) == 0;
  if (f)
    fclose (f);
  free (back);
  return same;
}

static void
test_cli (void)
{
  struct fixture fx = standard ();
  unsigned char *data;
  size_t size;
  char out[4096];
  const char *list[] = { "dllpath", "--list", "t-cli.exe" };
  const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                            "--replace", "delayed.dll", DELAYED_PATH,
                            "t-cli.exe" };
  const char *revert[] = { "dllpath", "--revert", "mylib.dll",
                           "--revert", "delayed.dll", "t-cli.exe" };
  const char *bare[] = { "dllpath", "--replace", "mylib.dll", "mylib.dll",
                         "t-cli.exe" };
  const char *none[] = { "dllpath", "t-cli.exe" };
  const char *both[] = { "dllpath", "--list", "--replace", "a.dll",
                         "C:\\a.dll", "t-cli.exe" };
  const char *dangling[] = { "dllpath", "--replace", "a.dll" };
  const char *dangling_revert[] = { "dllpath", "--revert" };
  const char *missing[] = { "dllpath", "--list", "t-absent.exe" };
  const char *directory[] = { "dllpath", "--list", "." };
  const char *ended[] = { "dllpath", "--list", "--", "--t-odd.exe" };
  const char *unended[] = { "dllpath", "--list", "--t-odd.exe" };
  const char *no_file[] = { "dllpath", "--list", "--" };
  const char *two_files[] = { "dllpath", "--list", "--", "--list",
                              "t-cli.exe" };
  const char *twice[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                          "--replace", "MYLIB.DLL",
                          "C:\\x\\MYLIB.DLL", "t-cli.exe" };
  const char *twice_revert[] = { "dllpath", "--revert", "mylib.dll",
                                 "--revert", "mylib.dll", "t-cli.exe" };

  current_test = "command line";
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-cli.exe", data, size) == 0);

  CHECK (run (3, list, out, sizeof out) == 0);
  CHECK (strcmp (out, "section\t3\t301\n"
                      "static\tslot\tmylib.dll\tmylib.dll\n"
                      "static\tslot\tKERNEL32.dll\tKERNEL32.dll\n"
                      "delayed\tslot\tdelayed.dll\tdelayed.dll\n")
         == 0);

  CHECK (run (8, replace, out, sizeof out) == 0);
  CHECK (run (3, list, out, sizeof out) == 0);
  CHECK (strcmp (out, "section\t3\t301\n"
                      "static\tslot\tmylib.dll\t" LIB_PATH "\n"
                      "static\tslot\tKERNEL32.dll\tKERNEL32.dll\n"
                      "delayed\tslot\tdelayed.dll\t" DELAYED_PATH "\n")
         == 0);

  /* A bare name is no path: --revert undoes.  */
  CHECK (run (5, bare, out, sizeof out) == 1);

  /* Revert, on the command line: the file is again the bytes it was.  */
  CHECK (run (6, revert, out, sizeof out) == 0);
  CHECK (file_holds ("t-cli.exe", data, size));

  /* A listing that cannot be written is an error.  A stream opened for
     reading fails every write, on the C libraries dllpath builds with.  */
  {
    FILE *unwritable;

    CHECK (write_bytes ("t-unwritable.txt", (const unsigned char *) "x", 1)
           == 0);
    unwritable = fopen ("t-unwritable.txt", "rb");
    CHECK (unwritable != NULL);
    if (unwritable)
      {
        CHECK (run_to (unwritable, 3, list) == 1);
        CHECK (strstr (run_err, "cannot write the listing") != NULL);
        CHECK (strstr (run_err, "t-cli.exe") != NULL);
        fclose (unwritable);
      }
    remove ("t-unwritable.txt");
  }

  /* A file with no operation is a usage error, and the synopsis says an
     operation is required.  */
  CHECK (run (2, none, out, sizeof out) == 2);
  CHECK (strstr (run_err, "dllpath (--replace NAME PATH | --revert NAME)... "
                          "FILE") != NULL);
  CHECK (run (6, both, out, sizeof out) == 2);
  CHECK (run (3, dangling, out, sizeof out) == 2);
  CHECK (run (2, dangling_revert, out, sizeof out) == 2);
  CHECK (run (3, missing, out, sizeof out) == 1);
  /* An I/O error names the file and says why.  */
  CHECK (strstr (run_err, "t-absent.exe") != NULL);
  CHECK (strstr (run_err, strerror (ENOENT)) != NULL);
  /* A directory is no file to read.  */
  CHECK (run (3, directory, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: .: ") != NULL);

  /* -- ends the options, so a file may be named like one.  */
  CHECK (write_bytes ("--t-odd.exe", data, size) == 0);
  CHECK (run (4, ended, out, sizeof out) == 0);
  CHECK (strncmp (out, "section\t3\t301\n", 13) == 0);
  CHECK (run (3, unended, out, sizeof out) == 2);
  CHECK (strstr (run_err, "unknown option --t-odd.exe") != NULL);
  CHECK (run (3, no_file, out, sizeof out) == 2);
  CHECK (run (5, two_files, out, sizeof out) == 2);
  remove ("--t-odd.exe");

  /* One operation to a DLL, however its name is spelled.  */
  CHECK (run (8, twice, out, sizeof out) == 2);
  CHECK (strstr (run_err, "MYLIB.DLL is named by two operations") != NULL);
  CHECK (run (6, twice_revert, out, sizeof out) == 2);
  CHECK (strstr (run_err, "mylib.dll is named by two operations") != NULL);
  CHECK (file_holds ("t-cli.exe", data, size));

  remove ("t-cli.exe");
  free (data);
}

#ifndef _WIN32
/* The modification time the tests give a file, long before any test runs, so
   that a write shows in it.  */
#define OLD_MTIME ((time_t) 1000000000)

static void
set_mode (const char *path, mode_t mode)
{
  CHECK (chmod (path, mode) == 0);
}

static void
set_mtime (const char *path, time_t when)
{
  struct utimbuf times;

  times.actime = when;
  times.modtime = when;
  CHECK (utime (path, &times) == 0);
}

static time_t
mtime_of (const char *path)
{
  struct stat st;

  if (stat (path, &st) != 0)
    {
      fprintf (stderr, "FAIL %s: cannot stat %s\n", current_test, path);
      failures++;
      return 0;
    }
  return st.st_mtime;
}
#endif

/* What the command line writes: nothing, when an operation fails.  */
static void
test_cli_writes (void)
{
  struct fixture fx = standard ();
  unsigned char *data;
  size_t size;
  char out[4096];
  const char *bad_second[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                               "--revert", "absent.dll", "t-writes.exe" };
  const char *bad_path[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                             "--replace", "delayed.dll", "delayed.dll",
                             "t-writes.exe" };

  current_test = "command line writes";
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-writes.exe", data, size) == 0);

  /* An operation that fails after one that succeeded leaves the file as it
     was.  */
  CHECK (run (7, bad_second, out, sizeof out) == 1);
  CHECK (file_holds ("t-writes.exe", data, size));
  CHECK (run (8, bad_path, out, sizeof out) == 1);
  CHECK (file_holds ("t-writes.exe", data, size));
  remove ("t-writes.exe");
  free (data);
}

/* The bytes of the file at PATH, which hold at most CAPACITY: their number,
   or 0 if the file cannot be read.  */
static size_t
read_bytes (const char *path, unsigned char *data, size_t capacity)
{
  FILE *f = fopen (path, "rb");
  size_t n = 0;

  if (f)
    {
      n = fread (data, 1, capacity, f);
      fclose (f);
    }
  return n;
}

/* The checksum a --replace writes is the checksum of the file as written,
   which is not the one the file held, at a field on a word boundary and off
   one.  */
static void
test_cli_checksum (void)
{
  static const uint32_t offsets[] = { 0x80, 0x81 };
  size_t i;

  current_test = "command line checksum";
  for (i = 0; i < sizeof offsets / sizeof offsets[0]; i++)
    {
      struct fixture fx = standard ();
      unsigned char *data, *back;
      size_t size, back_size, field;
      char out[4096];
      const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                                "t-sum.exe" };

      fx.pe_offset = offsets[i];
      data = fixture_build (&fx, &size);
      back = xmalloc (size + 1);
      CHECK (write_bytes ("t-sum.exe", data, size) == 0);
      CHECK (run (5, replace, out, sizeof out) == 0);
      back_size = read_bytes ("t-sum.exe", back, size + 1);
      CHECK (back_size == size);

      /* The field is where the PE header puts it, apart from dllpath.  */
      field = (size_t) read32 (data + 0x3c) + 24 + 64;
      CHECK (read32 (back + field) == reference_checksum (back, size, field));
      CHECK (read32 (back + field) != read32 (data + field));
      remove ("t-sum.exe");
      free (back);
      free (data);
    }
}

/* A file is read whole whatever its size: before the reader's buffer fills,
   as it does, and after it grows.  The bytes after the last section, which
   the checksum covers, are what shows a file read short.  */
static void
test_cli_file_sizes (void)
{
  static const size_t sizes[] = { 0, 65535, 65536, 65537, 131072, 131073,
                                  300000 };
  size_t i;

  current_test = "command line file sizes";
  for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++)
    {
      struct fixture fx = standard ();
      struct dllpath_image img;
      unsigned char *data, *padded, *want;
      size_t size, total, k;
      char out[4096], err[DLLPATH_ERROR_SIZE];
      const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                                "t-size.exe" };

      data = fixture_build (&fx, &size);
      total = sizes[i] > size ? sizes[i] : size;
      padded = xmalloc (total);
      want = xmalloc (total + 1);
      memcpy (padded, data, size);
      for (k = size; k < total; k++)
        padded[k] = (unsigned char) (k * 7 + 1);
      memcpy (want, padded, total);

      /* What the library makes of the same bytes is what the file must hold
         afterwards.  */
      CHECK (dllpath_parse (&img, want, total, err) == 0);
      CHECK (dllpath_replace (&img, "mylib.dll", LIB_PATH, err) == 1);
      dllpath_finish (&img);
      dllpath_free (&img);

      CHECK (write_bytes ("t-size.exe", padded, total) == 0);
      CHECK (run (5, replace, out, sizeof out) == 0);
      CHECK (file_holds ("t-size.exe", want, total));
      remove ("t-size.exe");
      free (want);
      free (padded);
      free (data);
    }
}

/* A path given with forward slashes, or with both kinds, makes the file that
   the same path with backslashes does, and a path with a "..", a doubled
   separator, a trailing one or a part that ends in a period changes
   nothing.  */
static void
test_cli_slashes (void)
{
  static const char *const forward = "C:/nix/store/"
    "0123456789abcdfghijklmnpqrsvwxyz-mylib/bin/mylib.dll";
  static const char *const mixed = "C:\\nix/store\\"
    "0123456789abcdfghijklmnpqrsvwxyz-mylib/bin\\mylib.dll";
  static const char *const refused[] = {
    "C:\\nix\\..\\mylib.dll", "C:/nix/../mylib.dll", "C:/nix//mylib.dll",
    "C:/nix/mylib.dll/", "C:/nix./mylib.dll"
  };
  struct fixture fx = standard ();
  unsigned char *data, *want;
  size_t size, i;
  char out[4096];
  const char *with_backslashes[] = { "dllpath", "--replace", "mylib.dll",
                                     LIB_PATH, "t-slash.exe" };
  const char *with_slashes[] = { "dllpath", "--replace", "mylib.dll", NULL,
                                 "t-slash.exe" };

  current_test = "command line slashes";
  data = fixture_build (&fx, &size);
  want = xmalloc (size + 1);
  CHECK (write_bytes ("t-slash.exe", data, size) == 0);
  CHECK (run (5, with_backslashes, out, sizeof out) == 0);
  CHECK (read_bytes ("t-slash.exe", want, size + 1) == size);
  CHECK (memcmp (want, data, size) != 0);

  with_slashes[3] = forward;
  CHECK (write_bytes ("t-slash.exe", data, size) == 0);
  CHECK (run (5, with_slashes, out, sizeof out) == 0);
  CHECK (file_holds ("t-slash.exe", want, size));
  with_slashes[3] = mixed;
  CHECK (write_bytes ("t-slash.exe", data, size) == 0);
  CHECK (run (5, with_slashes, out, sizeof out) == 0);
  CHECK (file_holds ("t-slash.exe", want, size));

  for (i = 0; i < sizeof refused / sizeof refused[0]; i++)
    {
      with_slashes[3] = refused[i];
      CHECK (write_bytes ("t-slash.exe", data, size) == 0);
      CHECK (run (5, with_slashes, out, sizeof out) == 1);
      CHECK (file_holds ("t-slash.exe", data, size));
    }
  remove ("t-slash.exe");
  free (want);
  free (data);
}

/* A checksum the linker wrote that is not the file's is repaired, though
   every slot is as the operation would write it; a file given no checksum
   is given none.  */
static void
test_cli_stale_checksum (void)
{
  struct fixture fx = standard ();
  unsigned char *data, *written;
  size_t size, field;
  uint32_t correct;
  char out[4096];
  const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                            "t-stale.exe" };

  current_test = "command line stale checksum";
  data = fixture_build (&fx, &size);
  written = xmalloc (size + 1);
  field = (size_t) read32 (data + 0x3c) + 24 + 64;
  CHECK (write_bytes ("t-stale.exe", data, size) == 0);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (read_bytes ("t-stale.exe", written, size + 1) == size);
  correct = read32 (written + field);
  CHECK (correct == reference_checksum (written, size, field));
  CHECK (correct != read32 (data + field));

  /* The checksum the file had comes back, and the same replace finds each
     slot as it would write it.  */
  put_32 (written, field, read32 (data + field));
  CHECK (write_bytes ("t-stale.exe", written, size) == 0);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (read_bytes ("t-stale.exe", written, size + 1) == size);
  CHECK (read32 (written + field) == correct);
  remove ("t-stale.exe");
  free (data);

  fx.checksum = 0;
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-stale.exe", data, size) == 0);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (read_bytes ("t-stale.exe", written, size + 1) == size);
  CHECK (read32 (written + field) == 0);
  remove ("t-stale.exe");
  free (data);
  free (written);
}

/* Every error the command line reports names the file and says why.  */
static void
test_cli_messages (void)
{
  struct fixture fx = standard ();
  unsigned char *data, junk[256];
  size_t size;
  char out[4096];
  const char *list[] = { "dllpath", "--list", "t-msg.exe" };
  const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                            "t-msg.exe" };
  const char *absent[] = { "dllpath", "--replace", "absent.dll",
                           "C:\\x\\absent.dll", "t-msg.exe" };
  const char *relative[] = { "dllpath", "--replace", "mylib.dll",
                             "mylib.dll", "t-msg.exe" };

  current_test = "command line messages";

  memset (junk, 0x41, sizeof junk);
  CHECK (write_bytes ("t-msg.exe", junk, sizeof junk) == 0);
  CHECK (run (3, list, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: t-msg.exe: not a PE file") != NULL);
  CHECK (run (5, replace, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: t-msg.exe: not a PE file") != NULL);

  fx.fault = FAULT_VERSION_2;
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-msg.exe", data, size) == 0);
  free (data);
  CHECK (run (3, list, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: t-msg.exe: the .dllpath section is "
                          "format version 2") != NULL);

  fx = standard ();
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-msg.exe", data, size) == 0);
  CHECK (run (5, absent, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: t-msg.exe: imports no DLL named "
                          "absent.dll") != NULL);
  CHECK (run (5, relative, out, sizeof out) == 1);
  CHECK (strstr (run_err, "dllpath: t-msg.exe: mylib.dll is not an absolute "
                          "path") != NULL);
  CHECK (file_holds ("t-msg.exe", data, size));
  free (data);
  remove ("t-msg.exe");
}

#ifndef _WIN32

/* Reverting a file that holds the linker's names changes no byte, so the
   file is not opened for writing: it succeeds on a read-only file and leaves
   its modification time alone.  So does a --replace that writes what the slot
   holds.  */
static void
test_cli_no_op_writes (void)
{
  struct fixture fx = standard ();
  unsigned char *data;
  size_t size;
  char out[4096];
  const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                            "t-noop.exe" };
  const char *revert[] = { "dllpath", "--revert", "mylib.dll", "t-noop.exe" };

  current_test = "command line no-op writes";
  data = fixture_build (&fx, &size);
  CHECK (write_bytes ("t-noop.exe", data, size) == 0);

  set_mtime ("t-noop.exe", OLD_MTIME);
  set_mode ("t-noop.exe", 0444);
  CHECK (run (4, revert, out, sizeof out) == 0);
  CHECK (file_holds ("t-noop.exe", data, size));
  CHECK (mtime_of ("t-noop.exe") == OLD_MTIME);

  set_mode ("t-noop.exe", 0644);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (!file_holds ("t-noop.exe", data, size));
  set_mtime ("t-noop.exe", OLD_MTIME);
  set_mode ("t-noop.exe", 0444);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (mtime_of ("t-noop.exe") == OLD_MTIME);

  set_mode ("t-noop.exe", 0644);
  remove ("t-noop.exe");
  free (data);
}

#endif

#ifdef _WIN32

/* A file below directories whose names are DEEP_NAME_LENGTH characters, DEEP_
   LEVELS of them: past MAX_PATH, so it opens only through the \\?\ prefix.  */
#define DEEP_LEVELS 3
#define DEEP_NAME_LENGTH 90
#define DEEP_PATH_SIZE 1024

static void
test_long_path (void)
{
  struct fixture fx = standard ();
  wchar_t cwd[MAX_PATH], level[DEEP_NAME_LENGTH + 1];
  wchar_t dirs[DEEP_LEVELS][DEEP_PATH_SIZE], file[DEEP_PATH_SIZE];
  char relative[DEEP_LEVELS * (DEEP_NAME_LENGTH + 1) + 8];
  char prefixed[3 * DEEP_PATH_SIZE];
  const char *list[] = { "dllpath", "--list", relative };
  const char *list_prefixed[] = { "dllpath", "--list", prefixed };
  const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                            relative };
  unsigned char *data;
  size_t size, i;
  DWORD cwd_length;
  FILE *f;
  char out[4096];

  current_test = "long path";
  cwd_length = GetCurrentDirectoryW (MAX_PATH, cwd);
  CHECK (cwd_length > 0 && cwd_length < MAX_PATH);
  if (cwd_length == 0 || cwd_length >= MAX_PATH)
    return;
  for (i = 0; i < DEEP_NAME_LENGTH; i++)
    level[i] = L'a';
  level[DEEP_NAME_LENGTH] = 0;
  memset (relative, 0, sizeof relative);
  for (i = 0; i < DEEP_LEVELS; i++)
    {
      wcscpy (dirs[i], i ? dirs[i - 1] : L"\\\\?\\");
      if (i == 0)
        wcscat (dirs[0], cwd);
      wcscat (dirs[i], L"\\");
      wcscat (dirs[i], level);
      CHECK (CreateDirectoryW (dirs[i], NULL));
      memset (relative + strlen (relative), 'a', DEEP_NAME_LENGTH);
      strcat (relative, "\\");
    }
  strcat (relative, "t.exe");
  wcscpy (file, dirs[DEEP_LEVELS - 1]);
  wcscat (file, L"\\t.exe");

  data = fixture_build (&fx, &size);
  f = _wfopen (file, L"wb");
  CHECK (f != NULL);
  if (f)
    {
      CHECK (fwrite (data, 1, size, f) == size);
      fclose (f);
    }
  CHECK (run (3, list, out, sizeof out) == 0);
  CHECK (strncmp (out, "section\t3\t301\n", 13) == 0);
  CHECK (run (5, replace, out, sizeof out) == 0);
  CHECK (run (3, list, out, sizeof out) == 0);
  CHECK (strstr (out, LIB_PATH) != NULL);

  /* A name that has the \\?\ prefix opens as it is, with no second one.  */
  CHECK (WideCharToMultiByte (CP_UTF8, 0, file, -1, prefixed,
                              (int) sizeof prefixed, NULL, NULL) > 0);
  CHECK (run (3, list_prefixed, out, sizeof out) == 0);
  CHECK (strncmp (out, "section\t3\t301\n", 13) == 0);

  DeleteFileW (file);
  for (i = DEEP_LEVELS; i > 0; i--)
    RemoveDirectoryW (dirs[i - 1]);
  free (data);
}

#endif

/* FileAlignment is a power of two from 512 to 65536, and data starts at a
   multiple of it.  */
static void
test_file_alignment (void)
{
  static const uint32_t refused[] = { 0, 1, 0x100, 0x201, 0x300, 0x20000,
                                      0x40000000 };
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, pe, opt, sec, i;

  current_test = "file alignment";
  data = fixture_build (&fx, &size);
  pe = read32 (data + 0x3c);
  opt = pe + 24;
  sec = opt + (size_t) (data[pe + 20] | (data[pe + 21] << 8));

  CHECK (read32 (data + opt + 36) == 0x200);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  dllpath_free (&img);
  for (i = 0; i < sizeof refused / sizeof refused[0]; i++)
    {
      put_32 (data, opt + 36, refused[i]);
      expect_data_refused (data, size, "not a power of two from 512 to "
                           "65536");
    }

  /* The largest alignment passes that check, and meets the next: the data
     is at 0x400.  */
  put_32 (data, opt + 36, 0x10000);
  expect_data_refused (data, size, "section 0 has data at file offset 0x400, "
                       "which is not a multiple of the file alignment "
                       "0x10000");
  put_32 (data, opt + 36, 0x200);

  /* A section's data off the alignment, and a section without data, which
     has no offset to be off it.  */
  put_32 (data, sec + 20, 0x401);
  expect_data_refused (data, size, "section 0 has data at file offset 0x401, "
                       "which is not a multiple of the file alignment 0x200");
  put_32 (data, sec + 20, 0x400);
  put_32 (data, sec + SECTION_HEADER_SIZE + 16, 0);
  put_32 (data, sec + SECTION_HEADER_SIZE + 20, 0x401);
  expect_data_refused (data, size, "the .dllpath section is truncated");
  free (data);
}

/* A slot may not lie over the headers, the raw data of the .dllpath section
   or a table of import descriptors, terminator included.  Each layout here
   has its slot hold a name and then zeros, as a slot does, so only where the
   slot lies refuses it.  */
static void
test_slot_placement (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, pe, opt, first_slot;

  current_test = "slot placement";
  fx.n_statics = 1;
  fx.n_delayed = 0;
  fx.fault = FAULT_SLOT_ON_TERMINATOR;
  expect_image_refused (&fx, "the slot of mylib.dll overlaps the import "
                        "table");
  fx.fault = FAULT_SLOT_ON_RECORD;
  expect_image_refused (&fx, "the slot of mylib.dll overlaps the .dllpath "
                        "section");
  /* A slot of 8 bytes holds "a.dll" and its zeros over the two fields of
     a descriptor that no one reads.  */
  fx.statics = one_short;
  fx.slot_size = 8;
  fx.fault = FAULT_SLOT_ON_DESCRIPTOR;
  expect_image_refused (&fx, "the slot of a.dll overlaps the import table");
  fx.statics = two_statics;
  fx.slot_size = 0;
  fx.n_statics = 0;
  fx.n_delayed = 1;
  fx.fault = FAULT_SLOT_ON_DELAY_TERMINATOR;
  expect_image_refused (&fx, "the slot of delayed.dll overlaps the delay "
                        "import table");

  /* The headers end where SizeOfHeaders says, and a slot may start there.  */
  fx = standard ();
  data = fixture_build (&fx, &size);
  pe = read32 (data + 0x3c);
  opt = pe + 24;
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  first_slot = img.imports[0].name_off;
  CHECK (first_slot == 0x480);
  dllpath_free (&img);

  put_32 (data, opt + 60, (uint32_t) first_slot);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  dllpath_free (&img);
  put_32 (data, opt + 60, (uint32_t) first_slot + 1);
  expect_data_refused (data, size, "the slot of mylib.dll overlaps the "
                       "headers");
  free (data);
}

/* Sections whose addresses do not ascend, or overlap, are refused: by the
   parser, and by every operation of the command line, which then leaves the
   file as it is.  */
static void
test_section_order (void)
{
  static const struct
  {
    enum fixture_fault fault;
    const char *want;
  } cases[] = { { FAULT_SECTIONS_DESCEND, "section 1 starts at 0x800, before "
                                          "section 0 at 0x1000; the sections "
                                          "ascend in address" },
                { FAULT_SECTIONS_OVERLAP, "section 1 starts at 0x1010, inside "
                                          "section 0, which starts at 0x1000" } };
  size_t i;

  current_test = "section order";
  for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
    {
      struct fixture fx = standard ();
      unsigned char *data;
      size_t size;
      char out[4096];
      const char *replace[] = { "dllpath", "--replace", "mylib.dll", LIB_PATH,
                                "t-order.exe" };
      const char *revert[] = { "dllpath", "--revert", "mylib.dll",
                               "t-order.exe" };

      expect_parse_error (cases[i].fault, cases[i].want);
      fx.fault = cases[i].fault;
      data = fixture_build (&fx, &size);
      CHECK (write_bytes ("t-order.exe", data, size) == 0);
      CHECK (run (5, replace, out, sizeof out) == 1);
      CHECK (file_holds ("t-order.exe", data, size));
      CHECK (run (4, revert, out, sizeof out) == 1);
      CHECK (file_holds ("t-order.exe", data, size));
      remove ("t-order.exe");
      free (data);
    }
}

/* A section may start where the one before it ends, and not a byte before.
   The .dllpath section's address is nothing the parser reads, so it moves.  */
static void
test_section_boundary (void)
{
  struct fixture fx = standard ();
  struct dllpath_image img;
  char err[DLLPATH_ERROR_SIZE];
  unsigned char *data;
  size_t size, pe, sec, second;
  uint32_t first_end;

  current_test = "section boundary";
  data = fixture_build (&fx, &size);
  pe = read32 (data + 0x3c);
  sec = pe + 24 + (size_t) (data[pe + 20] | (data[pe + 21] << 8));
  second = sec + SECTION_HEADER_SIZE;
  first_end = read32 (data + sec + 12) + read32 (data + sec + 8);

  put_32 (data, second + 12, first_end);
  CHECK (dllpath_parse (&img, data, size, err) == 0);
  dllpath_free (&img);

  put_32 (data, second + 12, first_end - 1);
  expect_data_refused (data, size, "inside section 0");
  free (data);
}

/* Mutate images at random and parse and rewrite each: nothing may read or
   write outside the image.  Run under a sanitizer, this catches what the
   fuzz job would find first.  */
static void
test_mutations (void)
{
  struct fixture fx = standard ();
  unsigned char *pristine, *data;
  uint32_t state = 12345;
  size_t size;
  int round;

  current_test = "mutations";
  pristine = fixture_build (&fx, &size);
  data = xmalloc (size);
  for (round = 0; round < 20000; round++)
    {
      struct dllpath_image img;
      char err[DLLPATH_ERROR_SIZE];
      int flips, f;

      memcpy (data, pristine, size);
      state = state * 1103515245u + 12345u;
      flips = 1 + (int) ((state >> 16) % 8);
      for (f = 0; f < flips; f++)
        {
          size_t at;

          state = state * 1103515245u + 12345u;
          /* Most flips land in the headers and the tables, where they
             matter.  */
          at = (state >> 8) % (round % 2 ? size : 0x800);
          state = state * 1103515245u + 12345u;
          data[at] = (unsigned char) (state >> 16);
        }
      if (dllpath_parse (&img, data, size, err) == 0)
        {
          dllpath_replace (&img, "mylib.dll", LIB_PATH, err);
          dllpath_finish (&img);
          dllpath_free (&img);
        }
    }
  free (data);
  free (pristine);
}

/* The fixture the Ith seed of the fuzz corpus is built from.  */
static struct fixture
corpus_fixture (size_t i)
{
  struct fixture fx = standard ();

  switch (i)
    {
    case 1:
      fx.pe32 = 1;
      break;
    case 2:
      fx.with_section = 0;
      break;
    case 3:
      fx.cert = CERT_SIGNED;
      break;
    case 4:
      fx.n_delayed = 0;
      break;
    case 5:
      fx.pe32 = 1;
      fx.delay_va = 1;
      break;
    case 6:
      fx.pe_offset = 0x81;
      break;
    case 7:
      fx.reverse_entries = 1;
      break;
    case 8:
      fx.fault = FAULT_SECTIONS_OVERLAP;
      break;
    case 9:
      fx.fault = FAULT_SLOTS_OVERLAP;
      break;
    case 10:
      fx.fault = FAULT_STATIC_TABLE_RUNS_OUT;
      break;
    case 11:
      fx.n_statics = 1;
      fx.n_delayed = 0;
      fx.fault = FAULT_SLOT_ON_TERMINATOR;
      break;
    case 12:
      fx.n_statics = 1;
      fx.n_delayed = 0;
      fx.fault = FAULT_SLOT_ON_RECORD;
      break;
    case 13:
      fx.n_statics = 0;
      fx.fault = FAULT_SLOT_ON_DELAY_TERMINATOR;
      break;
    case 14:
      fx.statics = one_short;
      fx.n_statics = 1;
      fx.n_delayed = 0;
      fx.slot_size = 8;
      fx.fault = FAULT_SLOT_ON_DESCRIPTOR;
      break;
    default:
      break;
    }
  return fx;
}

/* Write the fixtures into DIR, as the fuzz job's seed corpus.  */
static int
write_corpus (const char *dir)
{
  static const char *const names[] = {
    "pe32plus", "pe32", "no-section", "signed", "no-delayed", "delay-va",
    "odd-lfanew", "reversed-entries", "overlapping-sections",
    "overlapping-slots", "table-runs-out", "slot-on-terminator",
    "slot-on-record", "slot-on-delay-terminator", "slot-on-descriptor"
  };
  size_t i;

  for (i = 0; i < sizeof names / sizeof names[0]; i++)
    {
      struct fixture fx = corpus_fixture (i);
      char path[1024];
      unsigned char *data;
      size_t size;
      int rc;

      data = fixture_build (&fx, &size);
      snprintf (path, sizeof path, "%s/%s.exe", dir, names[i]);
      rc = write_bytes (path, data, size);
      free (data);
      if (rc != 0)
        {
          fprintf (stderr, "cannot write %s\n", path);
          return 1;
        }
    }
  return 0;
}

int
main (int argc, char **argv)
{
  if (argc == 3 && strcmp (argv[1], "--corpus") == 0)
    return write_corpus (argv[2]);

  test_parse ();
  test_entry_order ();
  test_many_imports ();
  test_replace (0, "mylib.dll", LIB_PATH);
  test_replace (1, "mylib.dll", LIB_PATH);
  test_replace (0, "delayed.dll", DELAYED_PATH);
  test_replace (0, "KERNEL32.dll",
                "C:/Windows/System32/KERNEL32.dll");
  test_rewrite ();
  test_path_forms ();
  test_revert ();
  test_prefixed_slot ();
  test_revert_refusals ();
  test_refusals ();
  test_length_limits ();
  test_no_section ();
  test_checksum_reference ();
  test_checksum_alignment ();
  test_checksum_kept_zero ();
  test_faults ();
  test_slot_extent ();
  test_section_faults ();
  test_table_faults ();
  test_header_faults ();
  test_import_table_end ();
  test_delay_virtual_addresses ();
  test_delay_faults ();
  test_signed_detection ();
  test_not_pe ();
  test_cli ();
  test_cli_writes ();
  test_cli_checksum ();
  test_cli_file_sizes ();
  test_cli_slashes ();
  test_cli_stale_checksum ();
  test_cli_messages ();
#ifdef _WIN32
  test_long_path ();
#else
  test_cli_no_op_writes ();
#endif
  test_file_alignment ();
  test_slot_placement ();
  test_section_order ();
  test_section_boundary ();
  test_mutations ();

  if (failures)
    {
      fprintf (stderr, "%d check(s) failed\n", failures);
      return 1;
    }
  printf ("all tests passed\n");
  return 0;
}
