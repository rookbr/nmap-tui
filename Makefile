CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2
LIBS = -lncurses
TARGET = nmap-tui
SRCDIR = .
SOURCES = $(wildcard $(SRCDIR)/*.c)
OBJECTS = $(SOURCES:.c=.o)

.PHONY: all clean install uninstall

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) -o $(TARGET) $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(TARGET)
	rm -rf scans/

install: $(TARGET)
	sudo cp $(TARGET) /usr/local/bin/
	sudo chmod +x /usr/local/bin/$(TARGET)

uninstall:
	sudo rm -f /usr/local/bin/$(TARGET)

run: $(TARGET)
	./$(TARGET)

debug: CFLAGS += -g -DDEBUG
debug: $(TARGET)

help:
	@echo "Available targets:"
	@echo "  all      - Build the program"
	@echo "  clean    - Remove object files and executable"
	@echo "  install  - Install to /usr/local/bin"
	@echo "  uninstall- Remove from /usr/local/bin"
	@echo "  run      - Build and run the program"
	@echo "  debug    - Build with debug symbols"
	@echo "  help     - Show this help message"

# Dependencies
main.o: main.c nmap_scanner.h ui.h utils.h
nmap_scanner.o: nmap_scanner.c nmap_scanner.h ui.h utils.h
ui.o: ui.c ui.h utils.h nmap_scanner.h
utils.o: utils.c utils.h ui.h nmap_scanner.h
