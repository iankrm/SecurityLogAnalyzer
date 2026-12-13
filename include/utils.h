#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>
#include <stddef.h>

bool is_valid_ip(const char *ip);
char *trim_newline(char *text);

#endif