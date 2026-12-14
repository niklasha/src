/* internal.h

   Internal definitions used by Expat.  This is not needed to compile
   client code.

   The following calling convention macros are defined for frequently
   called functions:

   inline      - Used for selected internal functions for which inlining
                 may improve performance on some platforms.

   Note: Use of these macros is based on judgement, not hard rules,
         and therefore subject to change.
                            __  __            _
                         ___\ \/ /_ __   __ _| |_
                        / _ \\  /| '_ \ / _` | __|
                       |  __//  \| |_) | (_| | |_
                        \___/_/\_\ .__/ \__,_|\__|
                                 |_| XML parser

   Copyright (c) 2002-2003 Fred L. Drake, Jr. <fdrake@users.sourceforge.net>
   Copyright (c) 2002-2006 Karl Waclawek <karl@waclawek.net>
   Copyright (c) 2003      Greg Stein <gstein@users.sourceforge.net>
   Copyright (c) 2016-2026 Sebastian Pipping <sebastian@pipping.org>
   Copyright (c) 2018      Yury Gribov <tetra2005@gmail.com>
   Copyright (c) 2019      David Loffredo <loffredo@steptools.com>
   Copyright (c) 2023-2024 Sony Corporation / Snild Dolkow <snild@sony.com>
   Copyright (c) 2024      Taichi Haradaguchi <20001722@ymail.ne.jp>
   Copyright (c) 2026      Matthew Wozniczka <mattheww@simba.com>
   Copyright (c) 2026      Braian Plaku <braianplaku@gmail.com>
   Copyright (c) 2026      Florian Schmaus <florian.schmaus@codasip.com>
   Copyright (c) 2026      Brooks Davis <brooks@one-eyed-alien.net>
   Licensed under the MIT license:

   Permission is  hereby granted,  free of charge,  to any  person obtaining
   a  copy  of  this  software   and  associated  documentation  files  (the
   "Software"),  to  deal in  the  Software  without restriction,  including
   without  limitation the  rights  to use,  copy,  modify, merge,  publish,
   distribute, sublicense, and/or sell copies of the Software, and to permit
   persons  to whom  the Software  is  furnished to  do so,  subject to  the
   following conditions:

   The above copyright  notice and this permission notice  shall be included
   in all copies or substantial portions of the Software.

   THE  SOFTWARE  IS  PROVIDED  "AS  IS",  WITHOUT  WARRANTY  OF  ANY  KIND,
   EXPRESS  OR IMPLIED,  INCLUDING  BUT  NOT LIMITED  TO  THE WARRANTIES  OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
   NO EVENT SHALL THE AUTHORS OR  COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
   DAMAGES OR  OTHER LIABILITY, WHETHER  IN AN  ACTION OF CONTRACT,  TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
   USE OR OTHER DEALINGS IN THE SOFTWARE.

   SPDX-License-Identifier: MIT
*/

#if ! defined(INTERNAL_H)
#  define INTERNAL_H 1

#  if ! defined(inline)
#    ifdef __GNUC__
#      define inline __inline
#    endif /* __GNUC__ */
#  endif

#  ifndef inline
#    define inline
#  endif

#  if ! defined(XML_NONTESTING_STATIC)
#    if defined(XML_TESTING)
#      define XML_NONTESTING_STATIC // empty i.e. not static
#    else
#      define XML_NONTESTING_STATIC static
#    endif
#  endif

#  include <limits.h> // ULONG_MAX
#  include <stddef.h> // size_t

#  if defined(_WIN32)                                                          \
      && (! defined(__USE_MINGW_ANSI_STDIO)                                    \
          || (1 - __USE_MINGW_ANSI_STDIO - 1 == 0))
#    define EXPAT_FMT_LLX(midpart) "%" midpart "I64x"
#    define EXPAT_FMT_ULL(midpart) "%" midpart "I64u"
#    if defined(_WIN64) // Note: modifiers "td" and "zu" do not work for MinGW
#      define EXPAT_FMT_PTRDIFF_T(midpart) "%" midpart "I64d"
#      define EXPAT_FMT_SIZE_T(midpart) "%" midpart "I64u"
#    else
#      define EXPAT_FMT_PTRDIFF_T(midpart) "%" midpart "d"
#      define EXPAT_FMT_SIZE_T(midpart) "%" midpart "u"
#    endif
#  else
#    define EXPAT_FMT_LLX(midpart) "%" midpart "llx"
#    define EXPAT_FMT_ULL(midpart) "%" midpart "llu"
#    define EXPAT_FMT_PTRDIFF_T(midpart) "%" midpart "td"
#    define EXPAT_FMT_SIZE_T(midpart) "%" midpart "zu"
#  endif

#  ifndef UNUSED_P
#    define UNUSED_P(p) (void)p
#  endif

/* NOTE BEGIN If you ever patch these defaults to greater values
              for non-attack XML payload in your environment,
              please file a bug report with libexpat.  Thank you!
*/
#  define EXPAT_BILLION_LAUGHS_ATTACK_PROTECTION_MAXIMUM_AMPLIFICATION_DEFAULT \
    100.0f
#  define EXPAT_BILLION_LAUGHS_ATTACK_PROTECTION_ACTIVATION_THRESHOLD_DEFAULT  \
    8388608 // 8 MiB, 2^23

#  define EXPAT_ALLOC_TRACKER_MAXIMUM_AMPLIFICATION_DEFAULT 100.0f
#  define EXPAT_ALLOC_TRACKER_ACTIVATION_THRESHOLD_DEFAULT                     \
    67108864 // 64 MiB, 2^26

// NOTE: If function expat_alloc was user facing, EXPAT_MALLOC_ALIGNMENT would
//       have to take sizeof(long double) into account
union expat_align {
  long long l;
  void *p;
};
#  define EXPAT_MALLOC_ALIGNMENT sizeof(union expat_align)
#  define EXPAT_MALLOC_PADDING ((EXPAT_MALLOC_ALIGNMENT) - sizeof(size_t))

/* NOTE END */

#  include "expat.h" // so we can use type XML_Parser below

typedef unsigned long long XmlBigCount;

// NOTE: Type `ssize_t` and macro `SSIZE_MAX` are not guaranteed by C99
typedef long expat_ssize_t;
#  define EXPAT_SSIZE_MAX LONG_MAX

void _INTERNAL_trim_to_complete_utf8_characters(const char *from,
                                                const char **fromLimRef);

#  if defined(XML_GE) && XML_GE == 1
unsigned long long testingAccountingGetCountBytesDirect(XML_Parser parser);
unsigned long long testingAccountingGetCountBytesIndirect(XML_Parser parser);
const char *unsignedCharToPrintable(unsigned char c);
#  endif

extern
#  if ! defined(XML_TESTING)
    const
#  endif
    XML_Bool g_reparseDeferralEnabledDefault; // written ONLY in runtests.c
#  if defined(XML_TESTING)

int xmlSetHashSalt(XML_Parser parser, unsigned long hash_salt);

void *expat_malloc(XML_Parser parser, size_t size, int sourceLine);
void expat_free(XML_Parser parser, void *ptr, int sourceLine);
void *expat_realloc(XML_Parser parser, void *ptr, size_t size, int sourceLine);
extern unsigned int g_bytesScanned; // used for testing only
#  endif

/* Added in 2.9.0. */
enum XML_Prop_Error {
  XML_PROP_ERROR_NONE = 0, // i.e. success

  XML_PROP_ERROR_INVALID_KEY = 1,   // i.e. the property is not known at all
  XML_PROP_ERROR_INVALID_TYPE = 2,  // i.e. the property is known but expects a
                                    // different type (so a different
                                    // getter/setter would need to be called)
  XML_PROP_ERROR_INVALID_VALUE = 3, // i.e. the value is invalid (with a setter
                                    // function) or a NULL-pointer (with a
                                    // getter function)

  XML_PROP_ERROR_PARSER_NULL = 4,     // i.e. the parser argument is NULL
  XML_PROP_ERROR_PARSER_NOT_ROOT = 5, // i.e. the parser is not a root parser
                                      // but a subparser (and a root parser is
                                      // needed)

  /* potentially more error codes upcoming here */
};

/* Added in Expat 2.9.0. */
enum XML_Parser_Property {
#  if defined(XML_TESTING)
  XML_PROP_INVALID = 0,
#  endif
#  if defined(XML_GE) && XML_GE == 1
  XML_PROP_ALLOC_TRACKER_ACTIVATION_THRESHOLD = 1,   // of type `uint64_t`
  XML_PROP_ALLOC_TRACKER_MAXIMUM_AMPLIFICATION = 2,  // of type `double`
  XML_PROP_BILLION_LAUGHS_ACTIVATION_THRESHOLD = 3,  // of type `uint64_t`
  XML_PROP_BILLION_LAUGHS_MAXIMUM_AMPLIFICATION = 4, // of type `double`
#  endif
  XML_PROP_REPARSE_DEFERRAL_ENABLED = 5, // of type `XML_Bool`
  /* more properties upcoming here */
};

/* Added in Expat 2.9.0. */
enum XML_Prop_Error XMLCALL
XML_GetPropertyBool(XML_Parser parser, enum XML_Parser_Property property,
                    XML_Bool *value);
enum XML_Prop_Error XMLCALL
XML_GetPropertyDouble(XML_Parser parser, enum XML_Parser_Property property,
                      double *value);
enum XML_Prop_Error XMLCALL
XML_GetPropertyUInt64(XML_Parser parser, enum XML_Parser_Property property,
                      uint64_t *value);
enum XML_Prop_Error XMLCALL
XML_SetPropertyBool(XML_Parser parser, enum XML_Parser_Property property,
                    XML_Bool value);
enum XML_Prop_Error XMLCALL
XML_SetPropertyDouble(XML_Parser parser, enum XML_Parser_Property property,
                      double value);
enum XML_Prop_Error XMLCALL
XML_SetPropertyUInt64(XML_Parser parser, enum XML_Parser_Property property,
                      uint64_t value);

// Added in Expat 2.11.0.
enum XML_Status XMLCALL
XML_Parse64(XML_Parser parser, const char *s, size_t len, XML_Bool isFinal);

// Added in Expat 2.11.0.
void * XMLCALL
XML_GetBuffer64(XML_Parser parser, size_t len);

// Added in Expat 2.11.0.
enum XML_Status XMLCALL
XML_ParseBuffer64(XML_Parser parser, size_t len, XML_Bool isFinal);

uint64_t XMLCALL XML_GetCurrentLineNumber64(XML_Parser parser);
uint64_t XMLCALL XML_GetCurrentColumnNumber64(XML_Parser parser);
int64_t XMLCALL XML_GetCurrentByteIndex64(XML_Parser parser);
uint64_t XMLCALL XML_GetCurrentByteCount64(XML_Parser parser);
const char * XMLCALL
XML_GetInputContext64(XML_Parser parser, int64_t *offset, uint64_t *size);

#endif // not defined INTERNAL_H
