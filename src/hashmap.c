#include "hashmap.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static size_t hash_ip(const char *ip, size_t capacity)
{
    uint64_t hash = 5381;

    while (*ip) {
        hash = ((hash << 5) + hash) + (unsigned char)*ip;
        ip++;
    }

    return (size_t)(hash % capacity);
}

int hashmap_init(HashMap *map, size_t capacity)
{
    if (map == NULL || capacity == 0) {
        return -1;
    }

    map->buckets = calloc(capacity, sizeof(HashNode *));

    if (map->buckets == NULL) {
        return -1;
    }

    map->capacity = capacity;

    return 0;
}

int hashmap_increment(HashMap *map, const char *ip)
{
    if (map == NULL || map->buckets == NULL || ip == NULL) {
        return -1;
    }

    size_t index = hash_ip(ip, map->capacity);

    HashNode *node = map->buckets[index];

    while (node != NULL) {
        if (strcmp(node->ip, ip) == 0) {
            node->count++;
            return 0;
        }

        node = node->next;
    }

    node = calloc(1, sizeof(HashNode));

    if (node == NULL) {
        return -1;
    }

    strncpy(node->ip, ip, sizeof(node->ip) - 1);
    node->count = 1;

    node->next = map->buckets[index];
    map->buckets[index] = node;

    return 0;
}

unsigned int hashmap_get(const HashMap *map, const char *ip)
{
    if (map == NULL || map->buckets == NULL || ip == NULL) {
        return 0;
    }

    size_t index = hash_ip(ip, map->capacity);

    HashNode *node = map->buckets[index];

    while (node != NULL) {
        if (strcmp(node->ip, ip) == 0) {
            return node->count;
        }

        node = node->next;
    }

    return 0;
}

void hashmap_free(HashMap *map)
{
    if (map == NULL || map->buckets == NULL) {
        return;
    }

    for (size_t i = 0; i < map->capacity; i++) {
        HashNode *node = map->buckets[i];

        while (node != NULL) {
            HashNode *next = node->next;

            free(node);
            node = next;
        }
    }

    free(map->buckets);

    map->buckets = NULL;
    map->capacity = 0;
}