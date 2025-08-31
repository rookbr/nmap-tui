#ifndef NMAP_SCANNER_H
#define NMAP_SCANNER_H

#define MAX_PORTS 65536
#define MAX_COMMAND_LEN 1024
#define MAX_OUTPUT_LEN 8192

typedef struct {
    int port;
    char service[64];
    char version[128];
} port_info_t;

typedef struct {
    port_info_t ports[MAX_PORTS];
    int count;
} scan_result_t;

// Function prototypes
int run_initial_scan(const char *target_ip, scan_result_t *result);
int run_detailed_scan(const char *target_ip, const scan_result_t *initial_result, scan_result_t *detailed_result);
int parse_nmap_output(const char *filename, scan_result_t *result, int detailed);
void run_scan_workflow(const char *target_ip);

#endif
