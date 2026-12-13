#include "parser.h"
#include "utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

bool parse_event(const char *line, SecurityEvent *event)
{
    if (line == NULL || event == NULL) {
        return false;
    }

    char timestamp[32];
    char ip[IP_LENGTH];
    char username[USERNAME_LENGTH];
    char type[32];

    int fields = sscanf(
        line,
        "%31[^,],%45[^,],%45[^,],%31[^\r\n]",
        timestamp,
        ip,
        username,
        type
    );

    if (fields != 4 || !is_valid_ip(ip)) {
        return false;
    }

    int year, month, day, hour, minute, second;
    char extra;

    if (sscanf(
        timestamp,
        "%4d-%2d-%2dT%2d:%2d:%2d%c",
        &year, &month, &day,
        &hour, &minute, &second, &extra
    ) != 6) {
        return false;
    }

    if (year < 1970 || year > 9999 ||
        month < 1 || month > 12 ||
        day < 1 || day > 31 ||
        hour < 0 || hour > 23 ||
        minute < 0 || minute > 59 ||
        second < 0 || second > 59) {
        return false;
    }

    struct tm parsed_time = {0};

    parsed_time.tm_year = year - 1900;
    parsed_time.tm_mon = month - 1;
    parsed_time.tm_mday = day;
    parsed_time.tm_hour = hour;
    parsed_time.tm_min = minute;
    parsed_time.tm_sec = second;

    event->timestamp = _mkgmtime(&parsed_time);

    if (event->timestamp == (time_t)-1) {
        return false;
    }

    if (username[0] == '\0') {
        return false;
    }

    if (strcmp(type, "LOGIN_FAILED") == 0) {
        event->type = EVENT_LOGIN_FAILED;
    }
    else if (strcmp(type, "LOGIN_SUCCESS") == 0) {
        event->type = EVENT_LOGIN_SUCCESS;
    }
    else {
        event->type = EVENT_UNKNOWN;
    }

    strcpy(event->ip, ip);
    strcpy(event->username, username);

    return true;
}