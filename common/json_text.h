#ifndef FASTP2P_JSON_TEXT_H
#define FASTP2P_JSON_TEXT_H
#include "utf8.h"
#include <errno.h>
#include <json-c/json.h>
#include <limits.h>
#include <stdlib.h>
/* Strict parsing of one complete UTF-8 JSON text received from outside. */
static inline json_object *fp_json_exact(const void *data, size_t len, int flags) {
    json_tokener *t = json_tokener_new();
    if (!t)
        return NULL;
    json_tokener_set_flags(t, flags);
    errno = 0;
    json_object *o = json_tokener_parse_ex(t, data, (int)len);
    int range_error = errno == ERANGE;
    if (range_error || json_tokener_get_error(t) != json_tokener_success ||
        json_tokener_get_parse_end(t) != len) {
        if (o)
            json_object_put(o);
        o = NULL;
    }
    json_tokener_free(t);
    return o;
}
static inline int fp_json_high_byte(const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; ++i)
        if (data[i] & 0x80)
            return 1;
    return 0;
}
static inline void fp_json_escape_unit(char *out, size_t *pos, uint32_t unit) {
    static const char hex[] = "0123456789abcdef";
    out[(*pos)++] = '\\';
    out[(*pos)++] = 'u';
    out[(*pos)++] = hex[(unit >> 12) & 0x0Fu];
    out[(*pos)++] = hex[(unit >> 8) & 0x0Fu];
    out[(*pos)++] = hex[(unit >> 4) & 0x0Fu];
    out[(*pos)++] = hex[unit & 0x0Fu];
}
static inline char *fp_json_escape_strings(const unsigned char *bytes, size_t len, size_t *out_len) {
    if (len > (SIZE_MAX - 1) / 3)
        return NULL;
    char *out = malloc(len * 3 + 1);
    if (!out)
        return NULL;
    size_t i = 0, j = 0;
    int in_string = 0, escaped = 0;
    while (i < len) {
        unsigned char c = bytes[i];
        if (!in_string) {
            if (c >= 0x80u) {
                free(out);
                return NULL;
            }
            if (c == '"')
                in_string = 1;
            out[j++] = (char)c;
            ++i;
            continue;
        }
        if (escaped) {
            if (c >= 0x80u) {
                free(out);
                return NULL;
            }
            out[j++] = (char)c;
            escaped = 0;
            ++i;
            continue;
        }
        if (c == '\\') {
            out[j++] = '\\';
            escaped = 1;
            ++i;
            continue;
        }
        if (c == '"') {
            out[j++] = '"';
            in_string = 0;
            ++i;
            continue;
        }
        if (c < 0x80u) {
            out[j++] = (char)c;
            ++i;
            continue;
        }
        uint32_t cp = 0;
        if ((c & 0xE0u) == 0xC0u && i + 1 < len) {
            cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(bytes[i + 1] & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < len) {
            cp = ((uint32_t)(c & 0x0Fu) << 12) | ((uint32_t)(bytes[i + 1] & 0x3Fu) << 6) |
                 (uint32_t)(bytes[i + 2] & 0x3Fu);
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u && i + 3 < len) {
            cp = ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(bytes[i + 1] & 0x3Fu) << 12) |
                 ((uint32_t)(bytes[i + 2] & 0x3Fu) << 6) | (uint32_t)(bytes[i + 3] & 0x3Fu);
            i += 4;
        } else {
            free(out);
            return NULL;
        }
        if (cp <= 0xFFFFu) {
            fp_json_escape_unit(out, &j, cp);
        } else {
            uint32_t u = cp - 0x10000u;
            fp_json_escape_unit(out, &j, 0xD800u | (u >> 10));
            fp_json_escape_unit(out, &j, 0xDC00u | (u & 0x3FFu));
        }
    }
    out[j] = 0;
    *out_len = j;
    return out;
}
static inline json_object *fp_json_text(const void *data, size_t len, size_t limit) {
    const int strict = JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8;
    if (!data || len > limit || len > INT_MAX || !fp_utf8_valid(data, len))
        return NULL;
    json_object *o = fp_json_exact(data, len, strict);
    if (!o && fp_json_high_byte(data, len)) {
        size_t escaped_len = 0;
        char *escaped = fp_json_escape_strings(data, len, &escaped_len);
        if (escaped) {
            if (escaped_len <= INT_MAX)
                o = fp_json_exact(escaped, escaped_len, strict);
            free(escaped);
        }
    }
    return o;
}
#endif
