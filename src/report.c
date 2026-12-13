#include "report.h"

#include <stdio.h>

int export_text_report(
    const char *filename,
    const AnalysisSummary *summary,
    const ThreatRecord *threats,
    size_t threat_count
)
{
    if (filename == NULL || summary == NULL ||
        (threat_count > 0 && threats == NULL)) {
        return -1;
    }

    FILE *file = fopen(filename, "w");

    if (file == NULL) {
        return -1;
    }

    fprintf(file, "====================================\n");
    fprintf(file, "       SECURITY ANALYSIS REPORT\n");
    fprintf(file, "====================================\n\n");

    fprintf(file, "Total events: %zu\n", summary->total_events);
    fprintf(file, "Successful logins: %zu\n", summary->successful_logins);
    fprintf(file, "Failed logins: %zu\n", summary->failed_logins);
    fprintf(file, "Unknown events: %zu\n", summary->unknown_events);

    fprintf(file, "\nSUSPICIOUS IP ADDRESSES\n");
    fprintf(file, "------------------------------------\n");

    for (size_t i = 0; i < threat_count; i++) {
        fprintf(file, "IP: %s\n", threats[i].ip);
        fprintf(file, "Failed attempts: %u\n", threats[i].failed_attempts);
        fprintf(file, "Risk score: %d/100\n", threats[i].risk_score);
        fprintf(file, "Brute-force indicator: %s\n\n",
                threats[i].brute_force ? "YES" : "NO");
    }

    fprintf(file, "====================================\n");
    fprintf(file, "End of report\n");

    if (fclose(file) != 0) {
        return -1;
    }

    return 0;
}

int export_csv_report(
    const char *filename,
    const ThreatRecord *threats,
    size_t threat_count
)
{
    if (filename == NULL || (threat_count > 0 && threats == NULL)) {
        return -1;
    }

    FILE *file = fopen(filename, "w");

    if (file == NULL) {
        return -1;
    }

    fprintf(file, "IP,Failed Attempts,Risk Score,Brute Force\n");

    for (size_t i = 0; i < threat_count; i++) {
        fprintf(
            file,
            "%s,%u,%d,%s\n",
            threats[i].ip,
            threats[i].failed_attempts,
            threats[i].risk_score,
            threats[i].brute_force ? "YES" : "NO"
        );
    }

    if (fclose(file) != 0) {
        return -1;
    }

    return 0;
}