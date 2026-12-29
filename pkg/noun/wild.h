/// @file
///
/// Stateless `%wild` (wilt) jet dashboard — UIP-0122 / Jock wilt v1.
///
/// Wire format (Nock 11 dynamic hint with constant clue):
///
///   [11 [%wild [1 [label ver digest]]] body]
///
/// Resolution runs once at bytecode compile time (`_n_bint` in nock.c) and
/// again on checkpoint restore (`_n_ream`), binding an armed hint site directly
/// to a C function pointer (`u3n_wild.fun_f`) with zero cold state, zero
/// `%fast` lineage checks, and zero runtime hash lookups.
///
/// Drivers obey the three-valued `valOrPunt` contract:
///   - `bus` is RETAINED by the driver.
///   - Return a product noun only when certain `pro == *[bus body]`.
///   - Return `u3_none` to punt to the compiled fallback bytecode `body`
///     (preserving exact `%exit`, error stack, and divergence semantics,
///     including under `+mock`).

#ifndef U3_WILD_H
#define U3_WILD_H

#include "c3/c3.h"
#include "types.h"

  /** Types.
  **/
    /* u3j_wild_fn: stateless `%wild` driver function.
    **
    **   `bus` is RETAINED.  Returns product noun (PRODUCED) on hit, or
    **   `u3_none` to punt to the fallback Nock formula.
    */
      typedef u3_weak (*u3j_wild_fn)(u3_noun bus);

    /* u3j_wild_ent: static dashboard entry keyed by (label, ver, digest).
    */
      typedef struct _u3j_wild_ent {
        const c3_c*  lab_c;     //  label atom string (e.g. "jock-len")
        c3_w         ver_w;     //  semantic version
        c3_y         dig_y[32]; //  expected shax(jam(norm(body)))
        u3j_wild_fn  fun_f;     //  val-or-punt driver
        c3_o         liv_o;     //  enabled?
      } u3j_wild_ent;

  /** Functions.
  **/
    /* u3j_wild_norm(): strip syntactically-constant transparent debug hints
    **                  (`%hand`, `%hunk`, `%lose`, `%mean`, `%spot`) from
    **                  formula `fol`.  RETAIN `fol`, PRODUCE normalized copy.
    */
      u3_noun
      u3j_wild_norm(u3_noun fol);

    /* u3j_wild_digest(): compute 32-byte SHA-256 of jam(norm(fol)) matching
    **                    Hoon's `(shax (jam (norm fol)))` little-endian bytes.
    **                    RETAIN `fol`.
    */
      void
      u3j_wild_digest(u3_noun fol, c3_y out_y[32]);

    /* u3j_wild_resolve(): resolve `[label ver digest]` against the stateless
    **                     dashboard and verify `digest == shax(jam(norm(nef)))`.
    **                     RETAIN `clu` and `nef`.
    **                     Returns driver fn pointer on verified hit, NULL on miss.
    */
      u3j_wild_fn
      u3j_wild_resolve(u3_noun clu, u3_noun nef);

    /* u3j_wild_test_mode(): c3y if U3_WILD_TEST=1 canary verification is active.
    */
      c3_o
      u3j_wild_test_mode(void);

    /* u3j_wild_register(): register an entry into the runtime-extensible tail
    **                      of the stateless `%wild` dashboard (for tests).
    **                      Returns c3y on success, c3n if full.
    */
      c3_o
      u3j_wild_register(const c3_c* lab_c,
                        c3_w        ver_w,
                        const c3_y  dig_y[32],
                        u3j_wild_fn fun_f);

    /* u3j_wild_clear_extra(): clear dynamically registered test entries.
    */
      void
      u3j_wild_clear_extra(void);

#endif /* ifndef U3_WILD_H */
