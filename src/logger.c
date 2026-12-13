#include "logger.h"

void log_message(LogLevel level, const char *message) {

    const char *labels[] = {
        "INFO"
        "WARNING"
        "ERROR"
    };

    if (level < LOG_INFO || level > LOG_ERROR || message == NULL) {
        fprintf(stderr, "[%s] %s\n", labels[level], message);
    }


}