#ifndef UTILS_H
#define UTILS_H

#include "nmap_scanner.h"

// Utility function prototypes
int is_valid_ip(const char *ip);
void save_results_to_file(const scan_result_t *result, const char *target_ip);
char* get_timestamp(void);
void trim_whitespace(char *str);

#endif
