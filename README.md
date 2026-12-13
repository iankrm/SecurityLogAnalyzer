# Security Log Analyzer

A defensive cybersecurity log analysis application
developed in C.

## Features

- Security log ingestion
- Event parsing and validation
- IP address tracking
- Failed login detection
- Brute-force indicators
- Risk scoring
- Statistical analysis
- CSV report generation
- Text report generation

## Technologies

- C17
- GCC
- GDB
- Windows Winsock
- Git

## Project Structure

- src: Application implementation
- include: Header files
- tests: Unit tests
- sample_logs: Sample security datasets
- reports: Generated analysis reports

## Compilation

gcc -std=c17 -Wall -Wextra -Wpedantic -g -Iinclude src/*.c -o sla.exe -lws2_32

## Execution

./sla.exe sample_logs/auth.log

## Testing

gcc -std=c17 -Wall -Wextra -Wpedantic -g -Iinclude tests/test_main.c src/parser.c src/utils.c src/hashmap.c src/analyzer.c src/detector.c -o tests.exe -lws2_32

./tests.exe

## Purpose

Educational and defensive security log analysis.



Security-Log-Analyzer/
│
├── src/
│   ├── main.c
│   ├── logger.c
│   ├── parser.c
│   ├── analyzer.c
│   ├── detector.c
│   ├── hashmap.c
│   ├── report.c
│   └── utils.c
│
├── include/
│   ├── logger.h
│   ├── parser.h
│   ├── analyzer.h
│   ├── detector.h
│   ├── hashmap.h
│   ├── report.h
│   └── utils.h
│
├── tests/
│   └── test_main.c
│
├── sample_logs/
│   └── auth.log
│
├── reports/
│
├── README.md
├── Makefile
└── .gitignore