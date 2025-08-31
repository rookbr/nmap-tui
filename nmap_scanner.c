#define _GNU_SOURCE
#include "nmap_scanner.h"
#include "ui.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>
#include <signal.h>
#include <ncurses.h>

static int run_command_with_progress(char const* cmd, char const* status_msg, int update_seconds, int *was_cancelled) {
    // Fork and exec the command while showing periodic progress updates and allowing cancel with 'q'.
    pid_t pid = fork();
    if (pid < 0) {
        display_error("Failed to fork for scan");
        return -1;
    }
    if (pid == 0) {
        // Child: execute shell command
        execl("/bin/sh", "sh", "-c", cmd, (char*)NULL);
        _exit(127);
    }

    // Parent: poll child while updating UI
    int progress = 0;
    int status = 0;
    int cancelled = 0;
    nodelay(stdscr, TRUE);
    keypad(stdscr, TRUE);
    while (1) {
        // Non-blocking wait
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == -1) {
            nodelay(stdscr, FALSE);
            display_error("waitpid failed");
            return -1;
        }
        if (r == pid) {
            break; // finished
        }

        if (progress < 95) progress += 5; // creep progress, capped
        display_scan_status(status_msg, progress);

        // Check for cancel key
        int ch = getch();
        if (ch == 'q' || ch == 'Q') {
            cancelled = 1;
            kill(pid, SIGTERM);
            // give it a moment to exit, else SIGKILL
            sleep(1);
            waitpid(pid, NULL, WNOHANG);
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            break;
        }

        // Sleep in small chunks to remain responsive
        for (int i = 0; i < update_seconds * 10; i++) {
            struct timespec ts = {0, 100000000}; // 100ms
            nanosleep(&ts, NULL);
            int ch2 = getch();
            if (ch2 == 'q' || ch2 == 'Q') { cancelled = 1; break; }
        }
        if (cancelled) {
            kill(pid, SIGTERM);
            sleep(1);
            waitpid(pid, NULL, WNOHANG);
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            break;
        }
    }
    nodelay(stdscr, FALSE);
    if (was_cancelled) *was_cancelled = cancelled;
    if (cancelled) {
        display_message("Scan cancelled by user");
        return -2; // cancelled
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        display_error("Scan process exited with error");
        return -1;
    }
    display_scan_status("Scan completed! Parsing results...", 100);
    return 0;
}

int run_initial_scan(const char *target_ip, scan_result_t *result) {
    char command[MAX_COMMAND_LEN];
    
    // Validate input
    if (!target_ip || strlen(target_ip) == 0) {
        display_error("Invalid target IP");
        return -1;
    }
    
    snprintf(command, sizeof(command), 
             "nmap -p- --min-rate 10000 -oA scans/nmap-alltcp %s > /dev/null 2>&1", target_ip);
    
    display_scan_status("Starting initial port scan...", 0);
    int cancelled = 0;
    int rc = run_command_with_progress(command, "Running initial port scan...", 5, &cancelled);
    if (rc != 0) {
        return rc; // -1 error, -2 cancelled
    }
    
    // Parse the results
    return parse_nmap_output("scans/nmap-alltcp.nmap", result, 0);
}

int run_detailed_scan(const char *target_ip, const scan_result_t *initial_result, scan_result_t *detailed_result) {
    char command[MAX_COMMAND_LEN];
    char ports_str[1024] = "";
    
    // Build port list string
    for (int i = 0; i < initial_result->count; i++) {
        char port_buf[16];
        snprintf(port_buf, sizeof(port_buf), "%d", initial_result->ports[i].port);
        
        if (i > 0) {
            strcat(ports_str, ",");
        }
        strcat(ports_str, port_buf);
    }
    
    snprintf(command, sizeof(command), 
             "nmap -p %s -sV -sC -oA scans/nmap-tcpscripts %s > /dev/null 2>&1", ports_str, target_ip);
    
    display_scan_status("Starting detailed scan on open ports...", 0);
    
    int cancelled = 0;
    int rc = run_command_with_progress(command, "Running detailed scan on open ports...", 5, &cancelled);
    if (rc != 0) {
        return rc;
    }
    
    // Parse the detailed results
    return parse_nmap_output("scans/nmap-tcpscripts.nmap", detailed_result, 1);
}

int parse_nmap_output(const char *filename, scan_result_t *result, int detailed __attribute__((unused))) {
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        return -1;
    }
    
    result->count = 0;
    char line[512];
    
    while (fgets(line, sizeof(line), fp) && result->count < MAX_PORTS) {
        // Typical open line: "22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu ..."
        if (strstr(line, "/tcp") && strstr(line, " open ")) {
            int port = 0;
            char state[32] = {0};
            char service[64] = {0};
            char rest[256] = {0};
            // Parse port, state, service, and capture the remainder for version
            // Use scans with spaces columns from nmap normal format
            if (sscanf(line, "%d/tcp %31s %63s %255[^\n]", &port, state, service, rest) >= 3) {
                result->ports[result->count].port = port;
                // Copy service safely
                snprintf(result->ports[result->count].service,
                         sizeof(result->ports[result->count].service),
                         "%s", service);
                // Trim and store rest as version string
                size_t len = strlen(rest);
                while (len > 0 && (rest[len-1] == ' ' || rest[len-1] == '\r')) { rest[--len] = '\0'; }
                snprintf(result->ports[result->count].version,
                         sizeof(result->ports[result->count].version),
                         "%s", rest);
                result->count++;
            }
        }
    }
    
    fclose(fp);
    return 0;
}

void run_scan_workflow(const char *target_ip) {
    // Allocate on heap to avoid large stack usage (struct ~13MB)
    scan_result_t *initial_result = calloc(1, sizeof(scan_result_t));
    scan_result_t *detailed_result = calloc(1, sizeof(scan_result_t));
    if (!initial_result || !detailed_result) {
        if (initial_result) free(initial_result);
        if (detailed_result) free(detailed_result);
        display_error("Memory allocation failed");
        return;
    }
    
    // Validate input
    if (!target_ip || strlen(target_ip) == 0) {
        display_error("Invalid target IP provided");
        goto cleanup;
    }
    
    // Run initial scan
    int rc = run_initial_scan(target_ip, initial_result);
    if (rc == -2) {
        // cancelled
        goto cleanup;
    } else if (rc != 0) {
        display_error("Initial scan failed");
        goto cleanup;
    }
    
    if (initial_result->count == 0) {
        display_message("No open ports found on target");
        goto cleanup;
    }
    
    // Display initial results
    display_scan_results(initial_result, "Initial Scan Results");
    
    // Show menu options
    static char option1[] = "Get detailed info about open ports";
    static char option2[] = "Save results to file";
    static char option3[] = "Exit";
    char *menu_options[] = {option1, option2, option3};
    
    int choice = show_menu("Choose an option:", menu_options, 3);
    
    switch (choice) {
        case 0: // Detailed scan
            rc = run_detailed_scan(target_ip, initial_result, detailed_result);
            if (rc == -2) {
                goto cleanup; // cancelled
            } else if (rc == 0) {
                // Show summarized table first
                display_scan_results(detailed_result, "Detailed Scan Results (Summary)");
                // Then allow browsing full nmap output per port
                browse_detailed_results("scans/nmap-tcpscripts.nmap", detailed_result);
                
                static char final_option1[] = "Save results to file";
                static char final_option2[] = "Exit";
                char *final_options[] = {final_option1, final_option2};
                int final_choice = show_menu("Choose an option:", final_options, 2);
                
                if (final_choice == 0) {
                    save_results_to_file(detailed_result, target_ip);
                }
            }
            break;
            
        case 1: // Save initial results
            save_results_to_file(initial_result, target_ip);
            break;
            
        case 2: // Exit
        default:
            break;
    }

cleanup:
    if (initial_result) free(initial_result);
    if (detailed_result) free(detailed_result);
}
