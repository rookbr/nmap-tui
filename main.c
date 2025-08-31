#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ncurses.h>
#include <sys/wait.h>
#include <time.h>
#include <signal.h>

#include "nmap_scanner.h"
#include "ui.h"
#include "utils.h"

int main(int argc __attribute__((unused)), char *argv[] __attribute__((unused))) {
    char target_ip[256];
    
    // Initialize ncurses
    if (init_ui() != 0) {
        fprintf(stderr, "Failed to initialize UI\n");
        return 1;
    }
    
    // Check if running as root and inform user
    if (geteuid() != 0) {
        display_message("Note: Running without root privileges.");
        display_message("For optimal performance, consider running with sudo.");
        wait_for_key();
    }
    
    // Main program loop
    display_welcome();
    
    if (get_target_ip(target_ip, sizeof(target_ip)) != 0) {
        cleanup_ui();
        return 1;
    }
    
    
    // Create scans directory if it doesn't exist
    system("mkdir -p scans");
    
    // Run the main scanning workflow
    run_scan_workflow(target_ip);
    
    cleanup_ui();
    return 0;
}
