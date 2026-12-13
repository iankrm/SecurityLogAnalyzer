#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>

#include "logger.h"
#include "parser.h"
#include "analyzer.h"
#include "detector.h"
#include "report.h"

#define MAX_LINE_LENGTH 512
#define INITIAL_CAPACITY 128

static int load_logs(
    const char *filename,
    SecurityEvent **events,
    size_t *event_count,
    size_t *invalid_count
)
{
    FILE *file = fopen(filename, "r");

    if (file == NULL) {
        log_message(LOG_ERROR, "Could not open input log.");
        return -1;
    }

    size_t capacity = INITIAL_CAPACITY;

    SecurityEvent *records =
        malloc(capacity * sizeof(SecurityEvent));

    if (records == NULL) {
        fclose(file);
        return -1;
    }

    char line[MAX_LINE_LENGTH];

    *event_count = 0;
    *invalid_count = 0;

    while (fgets(line, sizeof(line), file) != NULL) {

        if (strchr(line, '\n') == NULL && !feof(file)) {
            int character;

            while ((character = fgetc(file)) != '\n' &&
                   character != EOF) {
            }

            (*invalid_count)++;
            continue;
        }

        if (line[0] == '\n' || line[0] == '\r' || line[0] == '\0') {
            continue;
        }

        SecurityEvent event;

        if (!parse_event(line, &event)) {
            (*invalid_count)++;
            continue;
        }

        if (*event_count == capacity) {

            if (capacity > ((size_t)-1) / 2 / sizeof(SecurityEvent)) {
                free(records);
                fclose(file);
                return -1;
            }

            capacity *= 2;

            SecurityEvent *temporary = realloc(
                records,
                capacity * sizeof(SecurityEvent)
            );

            if (temporary == NULL) {
                free(records);
                fclose(file);
                return -1;
            }

            records = temporary;
        }

        records[*event_count] = event;
        (*event_count)++;
    }

    if (ferror(file)) {
        free(records);
        fclose(file);
        return -1;
    }

    fclose(file);

    *events = records;

    return 0;
}

int main(int argc, char *argv[])
{
    printf("\n");
    printf("========================================\n");
    printf("       SECURITY LOG ANALYZER\n");
    printf("========================================\n");

    if (argc != 2) {
        printf("Usage: sla.exe <logfile>\n");
        return EXIT_FAILURE;
    }

    WSADATA winsock_data;

    if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
        log_message(LOG_ERROR, "Winsock initialization failed.");
        return EXIT_FAILURE;
    }

    SecurityEvent *events = NULL;
    size_t event_count = 0;
    size_t invalid_count = 0;

    if (load_logs(
            argv[1],
            &events,
            &event_count,
            &invalid_count
        ) != 0) {

        WSACleanup();
        return EXIT_FAILURE;
    }

    printf("\n[1] Log ingestion completed.\n");
    printf("Valid events: %zu\n", event_count);
    printf("Invalid records: %zu\n", invalid_count);

    AnalysisSummary summary;

    analyze_events(events, event_count, &summary);

    printf("\n[2] Statistical analysis completed.\n");
    printf("Successful logins: %zu\n", summary.successful_logins);
    printf("Failed logins: %zu\n", summary.failed_logins);
    printf("Unknown events: %zu\n", summary.unknown_events);

    ThreatRecord *threats = NULL;
    size_t threat_count = 0;

    if (detect_brute_force(
            events,
            event_count,
            &threats,
            &threat_count
        ) != 0) {

        free(events);
        WSACleanup();
        return EXIT_FAILURE;
    }

    printf("\n[3] Threat detection completed.\n");
    printf("Suspicious IP addresses: %zu\n", threat_count);

    for (size_t i = 0; i < threat_count; i++) {
        printf(
            "\nIP: %s | Failures: %u | Risk: %d/100\n",
            threats[i].ip,
            threats[i].failed_attempts,
            threats[i].risk_score
        );
    }

    if (export_text_report(
            "reports/security_report.txt",
            &summary,
            threats,
            threat_count
        ) != 0) {

        log_message(LOG_ERROR, "Text report generation failed.");
    }

    if (export_csv_report(
            "reports/threat_report.csv",
            threats,
            threat_count
        ) != 0) {

        log_message(LOG_ERROR, "CSV report generation failed.");
    }

    printf("\n[4] Reports generated.\n");
    printf("reports/security_report.txt\n");
    printf("reports/threat_report.csv\n");

    free(threats);
    free(events);

    WSACleanup();

    printf("\nAnalysis completed successfully.\n");

    return EXIT_SUCCESS;
}