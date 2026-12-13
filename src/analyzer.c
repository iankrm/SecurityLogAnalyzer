#include "analyzer.h"

#include <string.h>

void analyze_events(
    const SecurityEvent *events,
    size_t count,
    AnalysisSummary *summary
)
{
    if (events == NULL || summary == NULL) {
        return;
    }

    memset(summary, 0, sizeof(*summary));

    summary->total_events = count;

    for (size_t i = 0; i < count; i++) {

        switch (events[i].type) {

            case EVENT_LOGIN_SUCCESS:
                summary->successful_logins++;
                break;

            case EVENT_LOGIN_FAILED:
                summary->failed_logins++;
                break;

            default:
                summary->unknown_events++;
                break;
        }
    }
}