/* Elixir/Erlang NIF: loads the NextSSL library and calls one of its functions through the generated call table
 * (dispatch.h). All policy (signatures, download, retry with larger buffers) is in lib/nextssl.ex. */
#include <dlfcn.h>
#include <erl_nif.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dispatch.h"

#define MAX_ARGS 16

typedef struct { const uint8_t *ptr; size_t len; } in_t;
typedef struct { uint8_t *ptr; size_t cap; size_t len; } out_t;
typedef struct { void *handle; } library_t;

/* One argument and the memory it owns. */
typedef struct {
  char kind; /* 's' string, 'i' input, 'o' buffer, 'p' out-value, 'u' scalar */
  in_t in;
  out_t out;
  uint64_t word;
  char *text;
  size_t text_len;
} slot_t;

static ErlNifResourceType *library_type;

static void wipe(void *p, size_t n) {
  volatile uint8_t *b = p;
  while (n--) *b++ = 0;
}

static ERL_NIF_TERM error(ErlNifEnv *env, const char *text) {
  return enif_make_tuple2(env, enif_make_atom(env, "error"), enif_make_string(env, text, ERL_NIF_LATIN1));
}

/* load(path) -> {ok, library} | {error, text}. Handles stay open: the library keeps state (DRBG, sessions). */
static ERL_NIF_TERM nif_load(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
  ErlNifBinary path;
  (void)argc;
  if (!enif_inspect_binary(env, argv[0], &path)) return enif_make_badarg(env);
  char *name = malloc(path.size + 1);
  if (!name) return error(env, "out of memory");
  memcpy(name, path.data, path.size);
  name[path.size] = 0;
  void *handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);
  free(name);
  if (!handle) {
    const char *why = dlerror();
    return error(env, why ? why : "dlopen failed");
  }
  library_t *lib = enif_alloc_resource(library_type, sizeof *lib);
  if (!lib) return error(env, "out of memory");
  lib->handle = handle;
  ERL_NIF_TERM term = enif_make_resource(env, lib);
  enif_release_resource(lib);
  return enif_make_tuple2(env, enif_make_atom(env, "ok"), term);
}

static void release(slot_t *slots, unsigned n) {
  for (unsigned i = 0; i < n; i++) {
    if (slots[i].text) {
      wipe(slots[i].text, slots[i].text_len);
      free(slots[i].text);
    }
    if (slots[i].out.ptr) {
      wipe(slots[i].out.ptr, slots[i].out.cap);
      free(slots[i].out.ptr);
    }
  }
}

/* Reads {s, nil | binary}, {i, binary}, {o, capacity}, {p, 0} or {u, integer}. */
static int read_slot(ErlNifEnv *env, ERL_NIF_TERM term, slot_t *s, uint64_t *raw) {
  const ERL_NIF_TERM *t;
  int arity;
  char tag[4];
  ErlNifBinary bin;
  ErlNifUInt64 num;
  if (!enif_get_tuple(env, term, &arity, &t) || arity != 2 || enif_get_atom(env, t[0], tag, sizeof tag, ERL_NIF_LATIN1) != 2) return 0;
  s->kind = tag[0];
  switch (s->kind) {
  case 's':
    if (enif_is_atom(env, t[1])) { *raw = 0; return 1; }
    if (!enif_inspect_binary(env, t[1], &bin)) return 0;
    s->text = malloc(bin.size + 1);
    if (!s->text) return 0;
    s->text_len = bin.size;
    memcpy(s->text, bin.data, bin.size);
    s->text[bin.size] = 0;
    *raw = (uint64_t)(uintptr_t)s->text;
    return 1;
  case 'i':
    /* The binary belongs to the calling process and stays valid for the whole call. */
    if (!enif_inspect_binary(env, t[1], &bin)) return 0;
    s->in.ptr = bin.size ? bin.data : NULL;
    s->in.len = bin.size;
    *raw = (uint64_t)(uintptr_t)&s->in;
    return 1;
  case 'o':
    if (!enif_get_uint64(env, t[1], &num)) return 0;
    s->out.ptr = calloc(num ? (size_t)num : 1, 1);
    if (!s->out.ptr) return 0;
    s->out.cap = (size_t)num;
    *raw = (uint64_t)(uintptr_t)&s->out;
    return 1;
  case 'p':
    *raw = (uint64_t)(uintptr_t)&s->word;
    return 1;
  case 'u':
    if (!enif_get_uint64(env, t[1], &num)) return 0;
    *raw = num;
    return 1;
  default:
    return 0;
  }
}

/* call(library, symbol, shape, slots) -> {code, message | nil, outputs}. An output is a binary or an integer; on an
 * error code it is the length the function asked for. */
static ERL_NIF_TERM nif_call(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
  library_t *lib;
  char symbol[96], shape[MAX_ARGS + 1];
  unsigned n = 0;
  (void)argc;
  if (!enif_get_resource(env, argv[0], library_type, (void **)&lib) ||
      enif_get_string(env, argv[1], symbol, sizeof symbol, ERL_NIF_LATIN1) <= 0 ||
      enif_get_string(env, argv[2], shape, sizeof shape, ERL_NIF_LATIN1) <= 0 ||
      !enif_get_list_length(env, argv[3], &n) || n > MAX_ARGS || n != strlen(shape))
    return enif_make_badarg(env);

  slot_t slots[MAX_ARGS];
  uint64_t raw[MAX_ARGS];
  memset(slots, 0, sizeof slots);
  memset(raw, 0, sizeof raw);
  ERL_NIF_TERM list = argv[3], head;
  for (unsigned i = 0; i < n; i++) {
    if (!enif_get_list_cell(env, list, &head, &list) || !read_slot(env, head, &slots[i], &raw[i])) {
      release(slots, n);
      return enif_make_badarg(env);
    }
  }

  void *f = dlsym(lib->handle, symbol);
  int32_t rc = 0;
  if (!f || !nextssl_invoke(f, shape, raw, &rc)) {
    release(slots, n);
    return error(env, f ? "no call table for this function" : "this library has no such function");
  }

  ERL_NIF_TERM outs = enif_make_list(env, 0);
  for (unsigned i = n; i-- > 0;) {
    slot_t *s = &slots[i];
    if (s->kind == 'p') {
      outs = enif_make_list_cell(env, enif_make_uint64(env, s->word), outs);
    } else if (s->kind == 'o') {
      ERL_NIF_TERM term = enif_make_uint64(env, s->out.len);
      if (rc == 0 && s->out.len <= s->out.cap) {
        unsigned char *data = enif_make_new_binary(env, s->out.len, &term);
        if (s->out.len) memcpy(data, s->out.ptr, s->out.len);
      }
      outs = enif_make_list_cell(env, term, outs);
    }
  }
  release(slots, n);

  ERL_NIF_TERM text = enif_make_atom(env, "nil");
  if (rc != 0) {
    const char *(*message)(int32_t);
    void *m = dlsym(lib->handle, "nextssl_error_message");
    if (m) {
      memcpy(&message, &m, sizeof message);
      const char *t = message(rc);
      if (t) text = enif_make_string(env, t, ERL_NIF_LATIN1);
    }
  }
  return enif_make_tuple3(env, enif_make_int(env, rc), text, outs);
}

static int on_load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
  (void)priv;
  (void)info;
  library_type = enif_open_resource_type(env, NULL, "nextssl_library", NULL, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
  return library_type ? 0 : 1;
}

static int on_upgrade(ErlNifEnv *env, void **priv, void **old, ERL_NIF_TERM info) {
  (void)old;
  return on_load(env, priv, info);
}

/* Key generation and proofs of some algorithms take seconds, so calls run on the dirty CPU schedulers. */
static ErlNifFunc functions[] = {
    {"load", 1, nif_load, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"call", 4, nif_call, ERL_NIF_DIRTY_JOB_CPU_BOUND},
};

ERL_NIF_INIT(Elixir.NextSSL.Nif, functions, on_load, NULL, on_upgrade, NULL)
