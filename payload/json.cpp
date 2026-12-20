// BloxAgent payload - minimal JSON reader. Arena allocated, no STL, no
// recursion beyond JSON_MAX_DEPTH.
#include "agent.h"

void json_arena_init(JsonArena* a) {
  a->blocks = 0;
  a->root = 0;
  a->failed = false;
}

void json_arena_free(JsonArena* a) {
  JsonBlock* b = a->blocks;
  while (b) {
    JsonBlock* next = b->next;
    pfree(b);
    b = next;
  }
  a->blocks = 0;
  a->root = 0;
}

void* json_alloc(JsonArena* a, u32 n) {
  if (!n) n = 1;
  n = (n + 7u) & ~7u;
  JsonBlock* b = a->blocks;
  if (!b || b->used + n > b->cap) {
    u32 cap = JSON_BLOCK;
    if (n + sizeof(JsonBlock) + 16 > cap) cap = n + (u32)sizeof(JsonBlock) + 16;
    b = (JsonBlock*)palloc(cap);
    if (!b) { a->failed = true; return 0; }
    b->next = a->blocks;
    b->used = (u32)sizeof(JsonBlock);
    b->cap = cap;
    a->blocks = b;
  }
  if (b->used + n > b->cap) { a->failed = true; return 0; }
  u8* base = (u8*)b;
  void* p = base + b->used;
  b->used += n;
  return p;
}

struct Parser {
  const char* s;
  u32 i;
  u32 n;
  JsonArena* a;
  int depth;
};

static void SkipWs(Parser* p) {
  while (p->i < p->n) {
    char c = p->s[p->i];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->i++;
    else break;
  }
}

static int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static u32 Utf8Encode(char* dst, u32 cp) {
  if (cp < 0x80) { dst[0] = (char)cp; return 1; }
  if (cp < 0x800) {
    dst[0] = (char)(0xC0 | (cp >> 6));
    dst[1] = (char)(0x80 | (cp & 0x3F));
    return 2;
  }
  if (cp < 0x10000) {
    dst[0] = (char)(0xE0 | (cp >> 12));
    dst[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    dst[2] = (char)(0x80 | (cp & 0x3F));
    return 3;
  }
  dst[0] = (char)(0xF0 | (cp >> 18));
  dst[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
  dst[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
  dst[3] = (char)(0x80 | (cp & 0x3F));
  return 4;
}

static bool ParseString(Parser* p, const char** out, u32* outLen) {
  if (p->i >= p->n || p->s[p->i] != '"') return false;
  p->i++;
  u32 rawStart = p->i;
  u32 j = p->i;
  while (j < p->n && p->s[j] != '"') {
    if (p->s[j] == '\\' && j + 1 < p->n) j += 2;
    else j++;
  }
  if (j >= p->n) return false;
  u32 rawLen = j - rawStart;
  char* dst = (char*)json_alloc(p->a, rawLen + 1);
  if (!dst) return false;
  u32 w = 0;
  u32 k = rawStart;
  while (k < j) {
    char c = p->s[k];
    if (c != '\\') { dst[w++] = c; k++; continue; }
    k++;
    if (k >= j) break;
    char e = p->s[k++];
    if (e == '"') dst[w++] = '"';
    else if (e == '\\') dst[w++] = '\\';
    else if (e == '/') dst[w++] = '/';
    else if (e == 'b') dst[w++] = (char)8;
    else if (e == 'f') dst[w++] = (char)12;
    else if (e == 'n') dst[w++] = (char)10;
    else if (e == 'r') dst[w++] = (char)13;
    else if (e == 't') dst[w++] = (char)9;
    else if (e == 'u') {
      u32 cp = 0;
      int h = 0;
      while (h < 4 && k < j) {
        int v = HexVal(p->s[k]);
        if (v < 0) break;
        cp = (cp << 4) | (u32)v;
        k++;
        h++;
      }
      if (cp >= 0xD800 && cp <= 0xDBFF && k + 1 < j && p->s[k] == '\\' && p->s[k + 1] == 'u') {
        k += 2;
        u32 lo = 0;
        int h2 = 0;
        while (h2 < 4 && k < j) {
          int v2 = HexVal(p->s[k]);
          if (v2 < 0) break;
          lo = (lo << 4) | (u32)v2;
          k++;
          h2++;
        }
        cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
      }
      w += Utf8Encode(dst + w, cp);
    } else {
      dst[w++] = e;
    }
  }
  dst[w] = 0;
  *out = dst;
  *outLen = w;
  p->i = j + 1;
  return true;
}

static JsonNode* ParseValue(Parser* p);

static JsonNode* ParseNumber(Parser* p) {
  u32 start = p->i;
  bool neg = false;
  if (p->i < p->n && p->s[p->i] == '-') { neg = true; p->i++; }
  u64 v = 0;
  bool any = false;
  while (p->i < p->n && p->s[p->i] >= '0' && p->s[p->i] <= '9') {
    any = true;
    u32 d = (u32)(p->s[p->i] - '0');
    if (v > (0x7FFFFFFFFFFFFFFFULL - d) / 10) v = 0x7FFFFFFFFFFFFFFFULL;
    else v = v * 10 + d;
    p->i++;
  }
  if (!any) { p->i = start; return 0; }
  if (p->i < p->n && p->s[p->i] == '.') {
    p->i++;
    while (p->i < p->n && p->s[p->i] >= '0' && p->s[p->i] <= '9') p->i++;
  }
  if (p->i < p->n && (p->s[p->i] == 'e' || p->s[p->i] == 'E')) {
    p->i++;
    if (p->i < p->n && (p->s[p->i] == '+' || p->s[p->i] == '-')) p->i++;
    while (p->i < p->n && p->s[p->i] >= '0' && p->s[p->i] <= '9') p->i++;
  }
  JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
  if (!node) return 0;
  pmemset(node, 0, sizeof(JsonNode));
  node->type = JT_NUM;
  node->ival = neg ? -(i64)v : (i64)v;
  return node;
}

static bool Literal(Parser* p, const char* lit) {
  u32 n = pstrlen(lit);
  if (p->i + n > p->n) return false;
  if (!pstrneq(p->s + p->i, lit, n)) return false;
  p->i += n;
  return true;
}

static JsonNode* ParseObject(Parser* p) {
  JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
  if (!node) return 0;
  pmemset(node, 0, sizeof(JsonNode));
  node->type = JT_OBJ;
  p->i++;
  SkipWs(p);
  if (p->i < p->n && p->s[p->i] == '}') { p->i++; return node; }
  JsonNode** tail = &node->child;
  for (;;) {
    SkipWs(p);
    const char* key = 0;
    u32 klen = 0;
    if (!ParseString(p, &key, &klen)) return 0;
    SkipWs(p);
    if (p->i >= p->n || p->s[p->i] != ':') return 0;
    p->i++;
    if (p->depth >= JSON_MAX_DEPTH) return 0;
    p->depth++;
    JsonNode* v = ParseValue(p);
    p->depth--;
    if (!v) return 0;
    v->key = key;
    v->klen = klen;
    *tail = v;
    tail = &v->next;
    SkipWs(p);
    if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
    if (p->i < p->n && p->s[p->i] == '}') { p->i++; break; }
    return 0;
  }
  return node;
}

static JsonNode* ParseArray(Parser* p) {
  JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
  if (!node) return 0;
  pmemset(node, 0, sizeof(JsonNode));
  node->type = JT_ARR;
  p->i++;
  SkipWs(p);
  if (p->i < p->n && p->s[p->i] == ']') { p->i++; return node; }
  JsonNode** tail = &node->child;
  for (;;) {
    if (p->depth >= JSON_MAX_DEPTH) return 0;
    p->depth++;
    JsonNode* v = ParseValue(p);
    p->depth--;
    if (!v) return 0;
    *tail = v;
    tail = &v->next;
    SkipWs(p);
    if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
    if (p->i < p->n && p->s[p->i] == ']') { p->i++; break; }
    return 0;
  }
  return node;
}

static JsonNode* ParseValue(Parser* p) {
  SkipWs(p);
  if (p->i >= p->n) return 0;
  char c = p->s[p->i];
  if (c == '{') return ParseObject(p);
  if (c == '[') return ParseArray(p);
  if (c == '"') {
    const char* s = 0;
    u32 n = 0;
    if (!ParseString(p, &s, &n)) return 0;
    JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
    if (!node) return 0;
    pmemset(node, 0, sizeof(JsonNode));
    node->type = JT_STR;
    node->sval = s;
    node->slen = n;
    return node;
  }
  if (c == 't') {
    if (!Literal(p, "true")) return 0;
    JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
    if (!node) return 0;
    pmemset(node, 0, sizeof(JsonNode));
    node->type = JT_BOOL;
    node->bval = true;
    return node;
  }
  if (c == 'f') {
    if (!Literal(p, "false")) return 0;
    JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
    if (!node) return 0;
    pmemset(node, 0, sizeof(JsonNode));
    node->type = JT_BOOL;
    node->bval = false;
    return node;
  }
  if (c == 'n') {
    if (!Literal(p, "null")) return 0;
    JsonNode* node = (JsonNode*)json_alloc(p->a, sizeof(JsonNode));
    if (!node) return 0;
    pmemset(node, 0, sizeof(JsonNode));
    node->type = JT_NULL;
    return node;
  }
  return ParseNumber(p);
}

JsonNode* json_parse(const char* text, u32 len, JsonArena* arena) {
  if (!text || !len || !arena) return 0;
  Parser p;
  p.s = text;
  p.i = 0;
  p.n = len;
  p.a = arena;
  p.depth = 0;
  JsonNode* root = ParseValue(&p);
  if (!root || arena->failed) return 0;
  arena->root = root;
  return root;
}

const JsonNode* json_get(const JsonNode* obj, const char* key) {
  if (!obj || !key || obj->type != JT_OBJ) return 0;
  u32 klen = pstrlen(key);
  for (const JsonNode* c = obj->child; c; c = c->next) {
    if (!c->key) continue;
    if (c->klen == klen && pstrneq(c->key, key, klen)) return c;
  }
  return 0;
}

const char* json_str(const JsonNode* n, u32* len) {
  if (len) *len = 0;
  if (!n || n->type != JT_STR) return 0;
  if (len) *len = n->slen;
  return n->sval;
}

i64 json_int(const JsonNode* n, i64 def) {
  if (!n) return def;
  if (n->type == JT_NUM) return n->ival;
  if (n->type == JT_BOOL) return n->bval ? 1 : 0;
  return def;
}

bool json_bool(const JsonNode* n, bool def) {
  if (!n) return def;
  if (n->type == JT_BOOL) return n->bval;
  if (n->type == JT_NUM) return n->ival != 0;
  return def;
}
