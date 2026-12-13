#ifndef HASHMAP_H
#define HASHMAP_H

#include <stddef.h>

typedef struct HashNode {

    char ip[46];
    unsigned int count;
    struct HashNode *next;

} HashNode;

typedef struct {
    HashNode **buckets;
    size_t capacity;

} HashMap;

int hashmap_init(HashMap *map, size_t capacity);
int hashmap_increment(HashMap *map, const char *ip);
unsigned int hashmap_get(const HashMap *map, const char *ip);
void hashmap_free(HashMap *map);

#endif