#ifndef PARSER_H
#define PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#define IP_LENGTH 46
#define USERNAME_LENGTH 46

typedef enum {
    EVENT_LOGIN_FAILED,
    EVENT_LOGIN_SUCCESS,
    EVENT_UNKNOWN
} EventType;

typedef struct {
    time_t timestamp;
    char ip[IP_LENGTH];
    char username[USERNAME_LENGTH];
    EventType type;

} SecurityEvent;

bool parse_event(const char *line, SecurityEvent *event);

#endif