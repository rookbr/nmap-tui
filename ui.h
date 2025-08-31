#ifndef UI_H
#define UI_H

#include <stddef.h>
#include "nmap_scanner.h"

// UI function prototypes
int init_ui(void);
void cleanup_ui(void);
void display_welcome(void);
int get_target_ip(char *buffer, size_t size);
void display_scan_status(const char *message, int progress);
void display_error(const char *message);
void display_message(const char *message);
void display_scan_results(const scan_result_t *result, const char *title);
int show_menu(const char *title, char *options[], int num_options);
void wait_for_key(void);
void draw_progress_bar(int y, int x, int width, int progress);
void draw_box(int y, int x, int height, int width, const char *title);

// Detailed results browser
void browse_detailed_results(const char *nmap_normal_file, const scan_result_t *result);

#endif
