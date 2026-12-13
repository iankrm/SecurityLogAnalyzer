#include "utils.h"

#include <string.h>
#include <stdlib.h>
#include <winsock2.h>
#include <ws2tcpip.h>

bool is_valid_ip(const char *ip) {
    if (ip == NULL) {
        return false;
    }

    unsigned char buffer[16];

    return inet_pton(AF_INET, ip, buffer) == 1 || inet_pton(AF_INET6, ip, buffer) == 1;
}

char *trim_newline(char *text) {
    if (text == NULL) {
        return NULL;

    }

    text[strcspn(text, "\r\n")] = '\0';

    return text;
}