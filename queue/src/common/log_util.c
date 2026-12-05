#define _DEFAULT_SOURCE

#include "common/log_util.h"
#include "common/protocol.h"

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

static atomic_int g_use_color = 1;

void ds_log_set_color(int enabled) {
    atomic_store_explicit(&g_use_color, enabled ? 1 : 0, memory_order_relaxed);
}

int ds_log_get_color(void) {
    return atomic_load_explicit(&g_use_color, memory_order_relaxed);
}

static void print_colored_v(FILE *fp, const char *fmt, va_list ap) {
    if (atomic_load_explicit(&g_use_color, memory_order_relaxed)) {
        flockfile(fp);
        vfprintf(fp, fmt, ap);
        funlockfile(fp);
        return;
    }
    char stack_buf[MAX_TEXT + 512];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int needed = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    if (needed < 0) {
        va_end(ap_copy);
        return;
    }

    const char *src = stack_buf;
    char *heap_buf = NULL;
    if ((size_t)needed >= sizeof(stack_buf)) {
        heap_buf = malloc((size_t)needed + 1);
        if (heap_buf != NULL) {
            vsnprintf(heap_buf, (size_t)needed + 1, fmt, ap_copy);
            src = heap_buf;
        }
    }
    va_end(ap_copy);

    flockfile(fp);
    for (const char *p = src; *p != '\0'; ) {
        unsigned char uc = (unsigned char)*p;
        if (uc == 0x1B) {
            if (p[1] == '[') {
                p += 2;
                while (*p != '\0' && !(*p >= '@' && *p <= '~')) {
                    p++;
                }
                if (*p != '\0') p++;
            } else if (p[1] == ']') {
                p += 2;
                while (*p != '\0' && *p != '\007') {
                    if (*p == '\033' && p[1] == '\\') {
                        p += 2;
                        break;
                    }
                    p++;
                }
                if (*p == '\007') p++;
            } else if (p[1] != '\0') {
                p += 2;
            } else {
                p++;
            }
        } else if (uc == 0xC2 && (unsigned char)p[1] >= 0x80 && (unsigned char)p[1] <= 0x9F) {
            p += 2;
        } else if (uc == '\r' || uc == '\b') {
            p++;
        } else {
            fputc(*p++, fp);
        }
    }
    funlockfile(fp);
    free(heap_buf);
}

void ds_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    print_colored_v(stdout, fmt, ap);
    va_end(ap);
}
