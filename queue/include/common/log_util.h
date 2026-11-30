#ifndef LOG_UTIL_H
#define LOG_UTIL_H

#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_DIM     "\033[2m"
#define CLR_RED     "\033[31m"
#define CLR_GREEN   "\033[32m"
#define CLR_YELLOW  "\033[33m"
#define CLR_BLUE    "\033[34m"
#define CLR_MAGENTA "\033[35m"
#define CLR_CYAN    "\033[36m"

void ds_log_set_color(int enabled);
int ds_log_get_color(void);
void ds_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
