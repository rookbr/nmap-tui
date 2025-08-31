#include "ui.h"
#include "utils.h"
#include <ncurses.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <stdio.h>

int init_ui(void) {
    // Check if we have a proper terminal
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        fprintf(stderr, "Error: This application requires a terminal (TTY)\n");
        fprintf(stderr, "Please run directly in a terminal, not through pipes or redirects\n");
        return -1;
    }
    
    // Initialize ncurses
    WINDOW *win = initscr();
    if (!win) {
        fprintf(stderr, "Error: Failed to initialize ncurses\n");
        return -1;
    }
    
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    
    // Check if terminal supports colors
    if (has_colors()) {
        start_color();
        init_pair(1, COLOR_GREEN, COLOR_BLACK);   // Success/header
        init_pair(2, COLOR_RED, COLOR_BLACK);     // Error
        init_pair(3, COLOR_YELLOW, COLOR_BLACK);  // Warning/progress
        init_pair(4, COLOR_CYAN, COLOR_BLACK);    // Info
        init_pair(5, COLOR_BLUE, COLOR_BLACK);    // Menu
    }
    
    return 0;
}

void cleanup_ui(void) {
    endwin();
}

void display_welcome(void) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    // Draw title box
    draw_box(2, (max_x - 50) / 2, 8, 50, "NMAP TUI Scanner");
    
    // Display welcome message
    attron(COLOR_PAIR(1) | A_BOLD);
    mvprintw(4, (max_x - 30) / 2, "Welcome to NMAP TUI Scanner");
    attroff(COLOR_PAIR(1) | A_BOLD);
    
    attron(COLOR_PAIR(4));
    mvprintw(6, (max_x - 40) / 2, "A user-friendly interface for nmap");
    mvprintw(7, (max_x - 35) / 2, "network reconnaissance and scanning");
    attroff(COLOR_PAIR(4));
    
    mvprintw(max_y - 2, (max_x - 20) / 2, "Press any key to continue...");
    
    refresh();
    getch();
}

int get_target_ip(char *buffer, size_t size) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    draw_box(5, (max_x - 60) / 2, 8, 60, "Target Configuration");
    
    attron(COLOR_PAIR(1) | A_BOLD);
    mvprintw(7, (max_x - 25) / 2, "Enter target IP address:");
    attroff(COLOR_PAIR(1) | A_BOLD);
    
    // Enable cursor and echo for input
    curs_set(1);
    echo();
    
    mvprintw(9, (max_x - 20) / 2, "IP: ");
    refresh();
    
    if (getnstr(buffer, size - 1) == ERR) {
        curs_set(0);
        noecho();
        return -1;
    }
    
    curs_set(0);
    noecho();
    
    // Basic IP validation
    if (!is_valid_ip(buffer)) {
        display_error("Invalid IP address format");
        return get_target_ip(buffer, size);
    }
    
    return 0;
}

void display_scan_status(const char *message, int progress) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    draw_box(8, (max_x - 60) / 2, 8, 60, "Scan Progress");
    
    attron(COLOR_PAIR(3) | A_BOLD);
    mvprintw(10, (max_x - strlen(message)) / 2, "%s", message);
    attroff(COLOR_PAIR(3) | A_BOLD);
    
    // Draw progress bar
    draw_progress_bar(12, (max_x - 40) / 2, 40, progress);
    
    mvprintw(14, (max_x - 15) / 2, "Progress: %d%%", progress);
    attron(COLOR_PAIR(4));
    mvprintw(15, (max_x - 34) / 2, "Press 'q' to cancel the current scan");
    attroff(COLOR_PAIR(4));
    
    refresh();
}

void display_error(const char *message) {
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    attron(COLOR_PAIR(2) | A_BOLD);
    mvprintw(max_y - 3, (max_x - strlen(message)) / 2, "ERROR: %s", message);
    attroff(COLOR_PAIR(2) | A_BOLD);
    
    mvprintw(max_y - 2, (max_x - 20) / 2, "Press any key to continue...");
    refresh();
    getch();
}

void display_message(const char *message) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    attron(COLOR_PAIR(4));
    mvprintw(max_y / 2, (max_x - strlen(message)) / 2, "%s", message);
    attroff(COLOR_PAIR(4));
    
    mvprintw(max_y - 2, (max_x - 20) / 2, "Press any key to continue...");
    refresh();
    getch();
}

void display_scan_results(const scan_result_t *result, const char *title) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    draw_box(2, 2, max_y - 6, max_x - 4, title);
    
    attron(COLOR_PAIR(1) | A_BOLD);
    mvprintw(4, 4, "Found %d open port(s):", result->count);
    attroff(COLOR_PAIR(1) | A_BOLD);
    
    // Table headers
    attron(COLOR_PAIR(5) | A_BOLD);
    mvprintw(6, 4, "%-8s %-15s %-30s", "Port", "Service", "Version");
    mvprintw(7, 4, "%-8s %-15s %-30s", "----", "-------", "-------");
    attroff(COLOR_PAIR(5) | A_BOLD);
    
    // Display ports
    int display_count = (result->count > max_y - 12) ? max_y - 12 : result->count;
    
    for (int i = 0; i < display_count; i++) {
        attron(COLOR_PAIR(4));
        mvprintw(8 + i, 4, "%-8d %-15s %-30s", 
                result->ports[i].port,
                result->ports[i].service,
                result->ports[i].version);
        attroff(COLOR_PAIR(4));
    }
    
    if (result->count > display_count) {
        attron(COLOR_PAIR(3));
        mvprintw(8 + display_count, 4, "... and %d more ports", 
                result->count - display_count);
        attroff(COLOR_PAIR(3));
    }
    
    mvprintw(max_y - 3, 4, "Press any key to continue...");
    refresh();
    getch();
}

int show_menu(const char *title, char *options[], int num_options) {
    clear();
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    int menu_height = num_options + 6;
    int menu_width = 50;
    
    draw_box((max_y - menu_height) / 2, (max_x - menu_width) / 2, 
             menu_height, menu_width, title);
    
    int selected = 0;
    int key;
    
    while (1) {
        // Display menu options
        for (int i = 0; i < num_options; i++) {
            int y = (max_y - menu_height) / 2 + 3 + i;
            int x = (max_x - menu_width) / 2 + 2;
            
            if (i == selected) {
                attron(COLOR_PAIR(1) | A_REVERSE);
                mvprintw(y, x, " > %s", options[i]);
                attroff(COLOR_PAIR(1) | A_REVERSE);
            } else {
                attron(COLOR_PAIR(4));
                mvprintw(y, x, "   %s", options[i]);
                attroff(COLOR_PAIR(4));
            }
        }
        
        mvprintw((max_y - menu_height) / 2 + menu_height - 2, 
                (max_x - 30) / 2, "Use ↑↓ to navigate, Enter to select");
        
        refresh();
        
        key = getch();
        switch (key) {
            case KEY_UP:
                selected = (selected - 1 + num_options) % num_options;
                break;
            case KEY_DOWN:
                selected = (selected + 1) % num_options;
                break;
            case '\n':
            case '\r':
            case KEY_ENTER:
                return selected;
            case 'q':
            case 'Q':
            case 27: // ESC
                return num_options - 1; // Return last option (usually exit)
        }
    }
}

void wait_for_key(void) {
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    
    mvprintw(max_y - 2, (max_x - 20) / 2, "Press any key to continue...");
    refresh();
    getch();
}

void draw_progress_bar(int y, int x, int width, int progress) {
    int filled = (progress * width) / 100;
    
    mvaddch(y, x, '[');
    
    attron(COLOR_PAIR(1));
    for (int i = 0; i < filled; i++) {
        mvaddch(y, x + 1 + i, '=');
    }
    attroff(COLOR_PAIR(1));
    
    attron(COLOR_PAIR(3));
    for (int i = filled; i < width - 2; i++) {
        mvaddch(y, x + 1 + i, '-');
    }
    attroff(COLOR_PAIR(3));
    
    mvaddch(y, x + width - 1, ']');
}

void draw_box(int y, int x, int height, int width, const char *title) {
    // Draw corners
    mvaddch(y, x, ACS_ULCORNER);
    mvaddch(y, x + width - 1, ACS_URCORNER);
    mvaddch(y + height - 1, x, ACS_LLCORNER);
    mvaddch(y + height - 1, x + width - 1, ACS_LRCORNER);
    
    // Draw horizontal lines
    for (int i = 1; i < width - 1; i++) {
        mvaddch(y, x + i, ACS_HLINE);
        mvaddch(y + height - 1, x + i, ACS_HLINE);
    }
    
    // Draw vertical lines
    for (int i = 1; i < height - 1; i++) {
        mvaddch(y + i, x, ACS_VLINE);
        mvaddch(y + i, x + width - 1, ACS_VLINE);
    }
    
    // Draw title if provided
    if (title && strlen(title) > 0) {
        int title_len = strlen(title);
        int title_x = x + (width - title_len - 2) / 2;
        
        attron(COLOR_PAIR(1) | A_BOLD);
        mvprintw(y, title_x, " %s ", title);
        attroff(COLOR_PAIR(1) | A_BOLD);
    }
}

static int load_file_lines(const char *path, char ***out_lines, int *out_count) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    size_t cap = 256;
    int count = 0;
    char **lines = malloc(sizeof(char*) * cap);
    char buf[1024];
    while (fgets(buf, sizeof(buf), fp)) {
        size_t len = strlen(buf);
        char *s = malloc(len + 1);
        memcpy(s, buf, len + 1);
        if (count >= (int)cap) {
            cap *= 2;
            lines = realloc(lines, sizeof(char*) * cap);
        }
        lines[count++] = s;
    }
    fclose(fp);
    *out_lines = lines;
    *out_count = count;
    return 0;
}

static void free_file_lines(char **lines, int count) {
    for (int i = 0; i < count; i++) free(lines[i]);
    free(lines);
}

// Extract contiguous lines describing a specific TCP port from nmap normal output
static void collect_port_block(char **lines, int line_count, int port, int *start_idx, int *end_idx) {
    *start_idx = -1;
    *end_idx = -1;
    char needle[32];
    snprintf(needle, sizeof(needle), "%d/tcp", port);

    for (int i = 0; i < line_count; i++) {
        if (strstr(lines[i], needle) && strstr(lines[i], " open ")) {
            *start_idx = i;
            // capture following indented/script-output lines as part of the block
            int j = i + 1;
            for (; j < line_count; j++) {
                // stop at next port line or blank summary separator
                if (strstr(lines[j], "/tcp ") && strstr(lines[j], " open ")) break;
                // many script outputs are prefixed by "|" or "|_" and may wrap without slash
                if (lines[j][0] == 'N' && strstr(lines[j], "PORT")) break; // new table header
            }
            *end_idx = j - 1;
            return;
        }
    }
}

static void show_scrollable_text(const char *title, char **lines, int start_idx, int end_idx) {
    clear();
    int max_y, max_x; getmaxyx(stdscr, max_y, max_x);
    int pad_top = 3, pad_bottom = 3;
    int view_h = max_y - (pad_top + pad_bottom);
    int view_w = max_x - 4;
    int scroll = 0;
    draw_box(1, 2, max_y - 2, max_x - 4, title);
    keypad(stdscr, TRUE);
    nodelay(stdscr, FALSE);
    while (1) {
        int total = (end_idx >= start_idx && start_idx >= 0) ? (end_idx - start_idx + 1) : 0;
        if (scroll < 0) scroll = 0;
        if (scroll > total - view_h) scroll = total - view_h;
        if (scroll < 0) scroll = 0;

        // render viewport
        for (int i = 0; i < view_h; i++) {
            move(1 + pad_top + i, 4);
            clrtoeol();
        }
        for (int i = 0; i < view_h && (start_idx + scroll + i) <= end_idx; i++) {
            const char *ln = lines[start_idx + scroll + i];
            // trim trailing newline for display
            int len = (int)strlen(ln);
            while (len > 0 && (ln[len-1] == '\n' || ln[len-1] == '\r')) len--;
            attron(COLOR_PAIR(4));
            mvprintw(1 + pad_top + i, 4, "%.*s", view_w - 2, ln);
            attroff(COLOR_PAIR(4));
        }
        attron(COLOR_PAIR(5));
        mvprintw(max_y - 3, 4, "↑/k, ↓/j scroll  |  PgUp/PgDn  |  q back");
        attroff(COLOR_PAIR(5));
        refresh();

        int ch = getch();
        if (ch == 'q' || ch == 'Q' || ch == 27) break;
        if (ch == KEY_UP || ch == 'k') scroll -= 1;
        else if (ch == KEY_DOWN || ch == 'j') scroll += 1;
        else if (ch == KEY_PPAGE) scroll -= view_h;
        else if (ch == KEY_NPAGE) scroll += view_h;
        else if (ch == KEY_HOME) scroll = 0;
        else if (ch == KEY_END) scroll = 1000000000; // clamp next loop
    }
}

void browse_detailed_results(const char *nmap_normal_file, const scan_result_t *result) {
    if (!nmap_normal_file || !result) return;
    char **lines = NULL; int line_count = 0;
    if (load_file_lines(nmap_normal_file, &lines, &line_count) != 0) {
        display_error("Failed to read detailed results file");
        return;
    }

    // Menu of ports
    int max_y, max_x; getmaxyx(stdscr, max_y, max_x);
    int selected = 0;
    keypad(stdscr, TRUE);
    nodelay(stdscr, FALSE);

    while (1) {
        clear();
        draw_box(1, 2, max_y - 2, max_x - 4, "Detailed Results Browser");
        attron(COLOR_PAIR(5) | A_BOLD);
        mvprintw(3, 4, "Select a port to view full details (Enter). q to exit.");
        attroff(COLOR_PAIR(5) | A_BOLD);

        int list_top = 5;
        int list_h = max_y - list_top - 3;
        int start = 0;
        if (selected >= list_h) start = selected - (list_h - 1);

        for (int i = 0; i < list_h && (start + i) < result->count; i++) {
            int idx = start + i;
            char row[128];
            snprintf(row, sizeof(row), "%5d  %-12s  %.40s",
                     result->ports[idx].port,
                     result->ports[idx].service,
                     result->ports[idx].version);
            if (idx == selected) {
                attron(COLOR_PAIR(1) | A_REVERSE);
                mvprintw(list_top + i, 4, "%s", row);
                attroff(COLOR_PAIR(1) | A_REVERSE);
            } else {
                attron(COLOR_PAIR(4));
                mvprintw(list_top + i, 4, "%s", row);
                attroff(COLOR_PAIR(4));
            }
        }
        refresh();

        int ch = getch();
        if (ch == 'q' || ch == 'Q' || ch == 27) break;
        if (ch == KEY_UP) selected = (selected - 1 + result->count) % result->count;
        else if (ch == KEY_DOWN) selected = (selected + 1) % result->count;
        else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            // Open scrollable full block for this port
            int s = -1, e = -1;
            collect_port_block(lines, line_count, result->ports[selected].port, &s, &e);
            char title[80];
            snprintf(title, sizeof(title), "Port %d full details", result->ports[selected].port);
            if (s != -1 && e != -1) {
                show_scrollable_text(title, lines, s, e);
            } else {
                // Fallback: show up to 200 lines around any occurrence
                int fallback_s = 0, fallback_e = line_count - 1;
                show_scrollable_text(title, lines, fallback_s, fallback_e);
            }
        }
    }

    free_file_lines(lines, line_count);
}
