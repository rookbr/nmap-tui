#include "utils.h"
#include "ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <arpa/inet.h>

int is_valid_ip(const char *ip) {
    struct sockaddr_in sa;
    int result = inet_pton(AF_INET, ip, &(sa.sin_addr));
    return result != 0;
}

void save_results_to_file(const scan_result_t *result, const char *target_ip) {
    char filename[256];
    char *timestamp = get_timestamp();
    
    snprintf(filename, sizeof(filename), "scan_results_%s_%s.txt", target_ip, timestamp);
    
    // Replace dots in IP with underscores for filename
    for (int i = 0; filename[i]; i++) {
        if (filename[i] == '.') {
            filename[i] = '_';
        }
    }
    
    FILE *fp = fopen(filename, "w");
    if (!fp) {
        display_error("Failed to create output file");
        free(timestamp);
        return;
    }
    
    fprintf(fp, "NMAP Scan Results\n");
    fprintf(fp, "=================\n\n");
    fprintf(fp, "Target IP: %s\n", target_ip);
    fprintf(fp, "Scan Date: %s\n", timestamp);
    fprintf(fp, "Total Open Ports: %d\n\n", result->count);
    
    fprintf(fp, "%-8s %-15s %-30s\n", "Port", "Service", "Version");
    fprintf(fp, "%-8s %-15s %-30s\n", "----", "-------", "-------");
    
    for (int i = 0; i < result->count; i++) {
        fprintf(fp, "%-8d %-15s %-30s\n", 
                result->ports[i].port,
                result->ports[i].service,
                result->ports[i].version);
    }
    
    fprintf(fp, "\n--- End of Report ---\n");
    fclose(fp);
    
    char message[512];
    snprintf(message, sizeof(message), "Results saved to: %s", filename);
    display_message(message);
    wait_for_key();
    
    free(timestamp);
}

char* get_timestamp(void) {
    time_t rawtime;
    struct tm *timeinfo;
    char *buffer = malloc(20);
    
    time(&rawtime);
    timeinfo = localtime(&rawtime);
    
    strftime(buffer, 20, "%Y%m%d_%H%M%S", timeinfo);
    return buffer;
}

void trim_whitespace(char *str) {
    char *end;
    
    // Trim leading space
    while (isspace((unsigned char)*str)) str++;
    
    // All spaces?
    if (*str == 0) return;
    
    // Trim trailing space
    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    
    // Write new null terminator
    end[1] = '\0';
}
