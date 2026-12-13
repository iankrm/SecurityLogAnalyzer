#ifndef DETECTOR_H
#define DETECTOR_H

#include "parser.h"
#include <stddef.h>

typedef struct {
    char ip[IP_LENGTH];
    unsigned int failed_attempts;
    int risk_score;
    bool brute_force;

}ThreatRecord;

int calculate_risk_score(unsigned int failures);
int detect_brute_force(
    const SecurityEvent *events,
    size_t count,
    ThreatRecord **threats,
    size_t *threat_count
);


#endif