/// @file
///
/// Stateless `%wild` (wilt) jet dashboard implementation.

#include "wild.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "allocate.h"
#include "imprison.h"
#include "retrieve.h"
#include "serial.h"
#include "urcrypt.h"

/* --------------------------------------------------------------------------
** Transparent-hint normalization & SHA-256 formula digest
** -------------------------------------------------------------------------- */

static inline c3_o
_wild_is_debug_tag(u3_noun tag)
{
  if ( c3n == u3ud(tag) ) return c3n;
  switch ( tag ) {
    case c3__hand:
    case c3__hunk:
    case c3__lose:
    case c3__mean:
    case c3__spot:
      return c3y;
    default:
      return c3n;
  }
}

/* _wild_clue_is_const(): syntactic soundness guard.
**   Returns c3y only when `clu` is guaranteed to terminate with a value
**   without evaluating arbitrary Nock: `[1 _]` or autocons of constant formulas.
*/
static c3_o
_wild_clue_is_const(u3_noun clu)
{
  if ( c3n == u3du(clu) ) return c3n;
  u3_noun h = u3h(clu);
  if ( 1 == h ) return c3y;
  if ( c3y == u3du(h) ) {
    return ( (c3y == _wild_clue_is_const(h)) &&
             (c3y == _wild_clue_is_const(u3t(clu))) )
      ? c3y : c3n;
  }
  return c3n;
}

/* u3j_wild_norm(): strip constant-clue transparent debug hints recursively.
**   RETAIN `fol`, PRODUCE normalized noun.
*/
u3_noun
u3j_wild_norm(u3_noun fol)
{
  if ( c3n == u3du(fol) ) {
    return u3k(fol);
  }
  u3_noun op = u3h(fol);
  u3_noun ar = u3t(fol);

  if ( c3y == u3du(op) ) {
    return u3nc(u3j_wild_norm(op), u3j_wild_norm(ar));
  }

  switch ( op ) {
    case 0:
    case 1:
      return u3k(fol);

    case 3:
    case 4:
      return u3nc(op, u3j_wild_norm(ar));

    case 2:
    case 5:
    case 7:
    case 8:
    case 12: {
      if ( c3n == u3du(ar) ) return u3k(fol);
      return u3nt(op, u3j_wild_norm(u3h(ar)), u3j_wild_norm(u3t(ar)));
    }

    case 6: {
      u3_noun b, c, d;
      if ( c3n == u3r_trel(ar, &b, &c, &d) ) return u3k(fol);
      return u3nq(6, u3j_wild_norm(b), u3j_wild_norm(c), u3j_wild_norm(d));
    }

    case 9: {
      if ( c3n == u3du(ar) ) return u3k(fol);
      return u3nt(9, u3k(u3h(ar)), u3j_wild_norm(u3t(ar)));
    }

    case 10: {
      u3_noun spec, tree;
      if ( c3n == u3r_cell(ar, &spec, &tree) ) return u3k(fol);
      if ( c3n == u3du(spec) ) return u3k(fol);
      return u3nt(10,
                  u3nc(u3k(u3h(spec)), u3j_wild_norm(u3t(spec))),
                  u3j_wild_norm(tree));
    }

    case 11: {
      u3_noun hif, nef;
      if ( c3n == u3r_cell(ar, &hif, &nef) ) return u3k(fol);
      if ( c3n == u3du(hif) ) {
        if ( c3y == _wild_is_debug_tag(hif) ) {
          return u3j_wild_norm(nef);
        }
        return u3nt(11, u3k(hif), u3j_wild_norm(nef));
      }
      else {
        u3_noun tag = u3h(hif);
        u3_noun clu = u3t(hif);
        if ( (c3y == _wild_is_debug_tag(tag)) &&
             (c3y == _wild_clue_is_const(clu)) ) {
          return u3j_wild_norm(nef);
        }
        return u3nt(11,
                    u3nc(u3k(tag), u3j_wild_norm(clu)),
                    u3j_wild_norm(nef));
      }
    }

    default:
      return u3k(fol);
  }
}

/* u3j_wild_digest(): SHA-256 over little-endian jam(norm(fol)) bytes,
**                    trimmed of trailing zeroes to match Hoon `(shax (jam x))`.
*/
void
u3j_wild_digest(u3_noun fol, c3_y out_y[32])
{
  u3_noun norm  = u3j_wild_norm(fol);
  c3_d    len_d = 0;
  c3_y*   byt_y = NULL;

  u3s_jam_xeno(norm, &len_d, &byt_y);
  u3z(norm);

  while ( (len_d > 0) && (0 == byt_y[len_d - 1]) ) {
    len_d--;
  }
  urcrypt_shay(byt_y, (size_t)len_d, out_y);
  c3_free(byt_y);
}

/* --------------------------------------------------------------------------
** Stateless `%wild` dashboard table & runtime env controls
** -------------------------------------------------------------------------- */

static c3_t _wild_env_init = 0;
static c3_o _wild_off_o    = c3n;
static c3_o _wild_test_o   = c3n;
static c3_o _wild_dump_o   = c3n;

static void
_wild_init_env(void)
{
  if ( _wild_env_init ) return;
  _wild_env_init = 1;
  const c3_c* s;
  if ( (s = getenv("U3_WILD_OFF"))  && ('1' == s[0]) ) _wild_off_o  = c3y;
  if ( (s = getenv("U3_WILD_TEST")) && ('1' == s[0]) ) _wild_test_o = c3y;
  if ( (s = getenv("U3_WILD_DUMP")) && ('1' == s[0]) ) _wild_dump_o = c3y;
}

c3_o
u3j_wild_test_mode(void)
{
  _wild_init_env();
  return _wild_test_o;
}

#define WILD_MAX_EXTRA 64

static u3j_wild_ent _wild_extra[WILD_MAX_EXTRA];
static c3_w         _wild_extra_n = 0;

/* Static pinned dashboard table.
**
** Entries are keyed by (label, ver, dig_y) where `dig_y` is the 32-byte
** little-endian SHA-256 of `jam(norm(body))` (use `U3_WILD_DUMP=1` to emit
** C-array initializers from compiled formulas).  Zero digests never arm.
*/
static u3j_wild_ent _wild_static[] = {
  { NULL, 0, {0}, NULL, c3n }
};

c3_o
u3j_wild_register(const c3_c* lab_c,
                  c3_w        ver_w,
                  const c3_y  dig_y[32],
                  u3j_wild_fn fun_f)
{
  if ( _wild_extra_n >= WILD_MAX_EXTRA ) {
    return c3n;
  }
  u3j_wild_ent* e = &_wild_extra[_wild_extra_n++];
  e->lab_c = lab_c;
  e->ver_w = ver_w;
  memcpy(e->dig_y, dig_y, 32);
  e->fun_f = fun_f;
  e->liv_o = c3y;
  return c3y;
}

void
u3j_wild_clear_extra(void)
{
  _wild_extra_n = 0;
}

static c3_o
_wild_lab_eq(u3_atom lab, const c3_c* str_c)
{
  c3_w slen = (c3_w)strlen(str_c);
  if ( u3r_met(3, lab) != slen ) return c3n;
  c3_y buf[128];
  if ( slen > sizeof(buf) ) return c3n;
  u3r_bytes(0, slen, buf, lab);
  return (0 == memcmp(buf, str_c, slen)) ? c3y : c3n;
}

static c3_o
_wild_dig_nonzero(const c3_y d[32])
{
  c3_y acc = 0;
  for ( c3_w i = 0; i < 32; ++i ) acc |= d[i];
  return (0 != acc) ? c3y : c3n;
}

static c3_y _wild_last_dump[32];
static c3_t _wild_has_dump = 0;

static void
_wild_dump_log(u3_atom lab, c3_w ver_w, const c3_y clu_y[32], const c3_y body_y[32])
{
  if ( _wild_has_dump && (0 == memcmp(_wild_last_dump, body_y, 32)) ) {
    return;
  }
  memcpy(_wild_last_dump, body_y, 32);
  _wild_has_dump = 1;

  c3_c* lab_c = u3r_string(lab);
  fprintf(stderr, "wild-dump: label=%%%s ver=%" PRIc3_w "\r\n", lab_c, ver_w);
  fprintf(stderr, "  clue-dig (le bytes): ");
  for ( c3_w i = 0; i < 32; ++i ) fprintf(stderr, "%02x", clu_y[i]);
  fprintf(stderr, "\r\n  body-dig (le bytes): ");
  for ( c3_w i = 0; i < 32; ++i ) fprintf(stderr, "%02x", body_y[i]);
  fprintf(stderr, "\r\n  C-array: {");
  for ( c3_w i = 0; i < 32; ++i ) {
    fprintf(stderr, "%s0x%02x", i ? "," : "", body_y[i]);
  }
  fprintf(stderr, "}\r\n");
  c3_free(lab_c);
}

static u3j_wild_fn
_wild_scan_table(const u3j_wild_ent* tab, c3_w len_w,
                 u3_atom lab, c3_w ver_w,
                 const c3_y clu_y[32], const c3_y body_y[32])
{
  for ( c3_w i = 0; i < len_w; ++i ) {
    const u3j_wild_ent* e = &tab[i];
    if ( !e->lab_c || !e->fun_f || (c3y != e->liv_o) ) continue;
    if ( e->ver_w != ver_w ) continue;
    if ( c3n == _wild_lab_eq(lab, e->lab_c) ) continue;
    if ( c3n == _wild_dig_nonzero(e->dig_y) ) continue;
    //  Both the clue's digest and the table's pinned digest must match body_y.
    if ( (0 == memcmp(e->dig_y, body_y, 32)) &&
         (0 == memcmp(clu_y,    body_y, 32)) ) {
      return e->fun_f;
    }
  }
  return NULL;
}

/* u3j_wild_resolve(): resolve `[label ver digest]` against dashboard & verify body.
*/
u3j_wild_fn
u3j_wild_resolve(u3_noun clu, u3_noun nef)
{
  _wild_init_env();
  if ( c3y == _wild_off_o ) {
    return NULL;
  }

  u3_noun lab, ver, dig;
  if ( c3n == u3r_trel(clu, &lab, &ver, &dig) ) {
    return NULL;
  }
  c3_w ver_w;
  if ( (c3n == u3ud(lab)) || (c3n == u3ud(ver)) || (c3n == u3ud(dig)) ||
       (c3n == u3r_safe_word(ver, &ver_w)) || (u3r_met(3, dig) > 32) ) {
    return NULL;
  }

  //  Fast pre-check: is (lab, ver) in either table (unless dump mode)?
  c3_o candidate = _wild_dump_o;
  c3_w static_n  = (c3_w)(sizeof(_wild_static) / sizeof(_wild_static[0]));
  if ( c3n == candidate ) {
    for ( c3_w i = 0; i < static_n; ++i ) {
      if ( _wild_static[i].lab_c && (_wild_static[i].ver_w == ver_w) &&
           (c3y == _wild_lab_eq(lab, _wild_static[i].lab_c)) ) {
        candidate = c3y; break;
      }
    }
  }
  if ( c3n == candidate ) {
    for ( c3_w i = 0; i < _wild_extra_n; ++i ) {
      if ( _wild_extra[i].lab_c && (_wild_extra[i].ver_w == ver_w) &&
           (c3y == _wild_lab_eq(lab, _wild_extra[i].lab_c)) ) {
        candidate = c3y; break;
      }
    }
  }
  if ( c3n == candidate ) {
    return NULL;
  }

  //  Extract 32-byte little-endian digest from `dig` atom (zero-padded to 32B)
  c3_y clu_y[32];
  memset(clu_y, 0, 32);
  u3r_bytes(0, 32, clu_y, dig);

  //  Compute verified SHA-256 digest over jam(norm(nef))
  c3_y body_y[32];
  u3j_wild_digest(nef, body_y);

  if ( c3y == _wild_dump_o ) {
    _wild_dump_log(lab, ver_w, clu_y, body_y);
  }

  u3j_wild_fn fn = _wild_scan_table(_wild_static, static_n, lab, ver_w, clu_y, body_y);
  if ( !fn ) {
    fn = _wild_scan_table(_wild_extra, _wild_extra_n, lab, ver_w, clu_y, body_y);
  }
  return fn;
}
