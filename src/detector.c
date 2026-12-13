#include "detector.h"
#include "hashmap.h"

#include <stdlib.h>
#include <string.h>

#define BRUTE_FORCE_THRESHOLD 5

int calculate_risk_score(unsigned int failures)
{
    if (failures >= 20) return 100;
    if (failures >= 10) return 85;
    if (failures >= 5) return 65;
    if (failures >= 3) return 40;

    return 10;
}

int detect_brute_force(
    const SecurityEvent *events,
    size_t count,
    ThreatRecord **threats,
    size_t *threat_count
)
{
    if (events == NULL || threats == NULL || threat_count == NULL) {
        return -1;
    }

    *threats = NULL;
    *threat_count = 0;

    HashMap map = {0};

    if (hashmap_init(&map, count + 1) != 0) {
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        if (events[i].type == EVENT_LOGIN_FAILED) {
            if (hashmap_increment(&map, events[i].ip) != 0) {
                hashmap_free(&map);
                return -1;
            }
        }
    }

    ThreatRecord *records = calloc(count, sizeof(ThreatRecord));

    if (records == NULL && count > 0) {
        hashmap_free(&map);
        return -1;
    }

    for (size_t i = 0; i < count; i++) {

        if (events[i].type != EVENT_LOGIN_FAILED) {
            continue;
        }

        unsigned int failures =
            hashmap_get(&map, events[i].ip);

        if (failures < BRUTE_FORCE_THRESHOLD) {
            continue;
        }

        int exists = 0;

        for (size_t j = 0; j < *threat_count; j++) {
            if (strcmp(records[j].ip, events[i].ip) == 0) {
                exists = 1;
                break;
            }
        }

        if (!exists) {
            strcpy(records[*threat_count].ip, events[i].ip);

            records[*threat_count].failed_attempts = failures;

            records[*threat_count].risk_score =
                calculate_risk_score(failures);

            records[*threat_count].brute_force = true;

            (*threat_count)++;
        }
    }

    hashmap_free(&map);

    *threats = records;

    return 0;
}