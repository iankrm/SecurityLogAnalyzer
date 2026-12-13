#ifndef ANALYZER_H
#define ANALYZER_H

#include "parser.h"
#include <stddef.h>

typedef struct {
    size_t total_events;
    size_t successful_logins;
    size_t failed_logins;
    size_t unknown_events;
}AnalysisSummary;

void analyze_events(
    const SecurityEvent *events,
    size_t count,
    AnalysisSummary *summary
);


#endif