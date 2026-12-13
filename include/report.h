#ifndef REPORT_H
#define REPORT_H

#include "analyzer.h"
#include "detector.h"
#include <stddef.h>

int export_text_report(
    const char *filename,
    const AnalysisSummary *summary,
    const ThreatRecord *threats,
    size_t threat_count
);

int export_csv_report(

    const char *filename,
    const ThreatRecord *threats,
    size_t threat_count
);

#endif