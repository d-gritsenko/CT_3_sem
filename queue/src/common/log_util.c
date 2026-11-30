#define _DEFAULT_SOURCE

#include "common/log_util.h"
#include "common/protocol.h"

#include <stdarg.h>
#include <stdio.h>

static int g_use_color = 1;

void ds_log_set_color(int enabled) {
    g_use_color = enabled ? 1 : 0;
}

int ds_log_get_color(void) {
    return g_use_color;
}

static void print_colored_v(FILE *fp, const char *fmt, va_list ap) {
    if (g_use_color) {
        vfprintf(fp, fmt, ap);
        return;
    }
    char buf[MAX_TEXT + 512];
    vsnprintf(buf, sizeof(buf), fmt, ap);
    for (const char *p = buf; *p != '\0'; ) {
        if (*p == '\033' && p[1] == '[') {
            p += 2;
            while (*p != '\0' && !(*p >= '@' && *p <= '~')) {
                p++;
            }
            if (*p != '\0') {
                p++;
            }
        } else {
            fputc(*p++, fp);
        }
    }
}

void ds_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    print_colored_v(stdout, fmt, ap);
    va_end(ap);
}
