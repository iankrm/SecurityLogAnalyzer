#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <winsock2.h>

#include "parser.h"
#include "analyzer.h"
#include "detector.h"
#include "hashmap.h"
#include "utils.h"

int main(void)
{
    WSADATA data;

    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);

    printf("\nSECURITY LOG ANALYZER TESTS\n");
    printf("===========================\n");

    /* Test 1: Valid IP address */

    assert(is_valid_ip("192.168.1.1"));
    printf("[PASS] Valid IP validation\n");

    /* Test 2: Invalid IP address */

    assert(!is_valid_ip("999.999.999.999"));
    printf("[PASS] Invalid IP rejection\n");

    /* Test 3: Parse a valid security event */

    SecurityEvent event;

    assert(parse_event(
        "2026-12-13T10:00:00,192.0.2.10,admin,LOGIN_FAILED",
        &event
    ));

    assert(event.type == EVENT_LOGIN_FAILED);
    assert(strcmp(event.ip, "192.0.2.10") == 0);

    printf("[PASS] Security event parsing\n");

    /* Test 4: Reject malformed events */

    assert(!parse_event(
        "INVALID DATA",
        &event
    ));

    char long_username[USERNAME_LENGTH + 1];
    memset(long_username, 'a', USERNAME_LENGTH);
    long_username[USERNAME_LENGTH] = '\0';

    char oversized_event[128];
    snprintf(
        oversized_event,
        sizeof(oversized_event),
        "2026-12-13T10:00:00,192.0.2.10,%s,LOGIN_FAILED",
        long_username
    );
    assert(!parse_event(oversized_event, &event));

    printf("[PASS] Malformed event rejection\n");

    /* Test 5: Hash table */

    HashMap map = {0};

    assert(hashmap_init(&map, 16) == 0);

    assert(hashmap_increment(&map, "192.0.2.10") == 0);
    assert(hashmap_increment(&map, "192.0.2.10") == 0);
    assert(hashmap_increment(&map, "192.0.2.20") == 0);

    assert(hashmap_get(&map, "192.0.2.10") == 2);
    assert(hashmap_get(&map, "192.0.2.20") == 1);

    hashmap_free(&map);

    printf("[PASS] Hash table operations\n");

    /* Test 6: Risk scoring */

    assert(calculate_risk_score(2) == 10);
    assert(calculate_risk_score(5) == 65);
    assert(calculate_risk_score(10) == 85);
    assert(calculate_risk_score(20) == 100);

    printf("[PASS] Risk scoring\n");

    /* Test 7: Analysis summary */

    SecurityEvent events[3] = {0};

    events[0].type = EVENT_LOGIN_FAILED;
    events[1].type = EVENT_LOGIN_SUCCESS;
    events[2].type = EVENT_UNKNOWN;

    AnalysisSummary summary;

    analyze_events(events, 3, &summary);

    assert(summary.total_events == 3);
    assert(summary.failed_logins == 1);
    assert(summary.successful_logins == 1);
    assert(summary.unknown_events == 1);

    printf("[PASS] Statistical analysis\n");

    /* Test 8: Threat detection */

    SecurityEvent attacks[6] = {0};

    for (int i = 0; i < 6; i++) {
        strcpy(attacks[i].ip, "192.0.2.10");
        attacks[i].type = EVENT_LOGIN_FAILED;
    }

    ThreatRecord *threats = NULL;
    size_t threat_count = 0;

    assert(detect_brute_force(
        attacks,
        6,
        &threats,
        &threat_count
    ) == 0);

    assert(threat_count == 1);
    assert(threats[0].failed_attempts == 6);
    assert(threats[0].risk_score == 65);

    free(threats);

    printf("[PASS] Brute-force detection\n");

    WSACleanup();

    printf("\nALL TESTS PASSED.\n");

    return EXIT_SUCCESS;
}