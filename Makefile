CC = gcc

CFLAGS = -std=c17 -Wall -Wextra -Wpedantic -g -Iinclude

LDFLAGS = -lws2_32

SOURCES = $(wildcard src/*.c)

TARGET = sla.exe

TEST_TARGET = tests.exe

TEST_SOURCES = tests/test_main.c \
               src/parser.c \
               src/utils.c \
               src/hashmap.c \
               src/analyzer.c \
               src/detector.c

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET) $(LDFLAGS)

test: $(TEST_SOURCES)
	$(CC) $(CFLAGS) $(TEST_SOURCES) -o $(TEST_TARGET) $(LDFLAGS)
	./$(TEST_TARGET)

clean:
	rm -f $(TARGET) $(TEST_TARGET)

.PHONY: all test clean