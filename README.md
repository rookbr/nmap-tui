# NMAP TUI Scanner

A user-friendly Text User Interface (TUI) application for running nmap scans on Linux systems. This tool provides an interactive interface for network reconnaissance with progress tracking and result management.

## Features

- **Interactive TUI**: Clean, colorful interface using ncurses
- **Two-stage scanning**: Initial port discovery followed by detailed service detection
- **Real-time progress tracking**: Progress bars with 5-second updates
- **Result management**: View, save, and export scan results
- **User-friendly navigation**: Keyboard-driven menus and options

## Prerequisites

- Linux system
- `nmap` installed and accessible in PATH
- `ncurses` development library
- GCC compiler

### Installing Dependencies

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install nmap libncurses5-dev gcc make
```

**CentOS/RHEL/Fedora:**
```bash
sudo yum install nmap ncurses-devel gcc make
# or for newer versions:
sudo dnf install nmap ncurses-devel gcc make
```

## Building

```bash
# Clone or navigate to the project directory
cd nmap-in-c

# Build the application
make

# Or build and run immediately
make run
```

## Usage

1. **Start the application:**
   ```bash
   # Basic functionality (may be slower)
   ./nmap-tui
   
   # Recommended: Run with sudo for optimal performance
   sudo ./nmap-tui
   ```

2. **Enter target IP:** Input the IP address you want to scan

3. **Initial scan:** The app runs `nmap -p- --min-rate 10000` to discover open ports

4. **Choose next action:**
   - Get detailed information about open ports
   - Save results to file
   - Exit

5. **Detailed scan** (if selected): Runs `nmap -p <ports> -sV -sC` for service detection

6. **Final options:** Save detailed results or exit

## Scan Commands

The application executes these nmap commands:

**Initial scan:**
```bash
nmap -p- --min-rate 10000 -oA scans/nmap-alltcp <target_ip>
```

**Detailed scan:**
```bash
nmap -p <open_ports> -sV -sC -oA scans/nmap-tcpscripts <target_ip>
```

## File Structure

```
nmap-in-c/
├── main.c           # Main application entry point
├── nmap_scanner.c   # Nmap execution and result parsing
├── nmap_scanner.h   # Scanner function declarations
├── ui.c             # User interface implementation
├── ui.h             # UI function declarations
├── utils.c          # Utility functions
├── utils.h          # Utility function declarations
├── Makefile         # Build configuration
├── README.md        # This file
└── scans/           # Directory for nmap output files (created automatically)
```

## Keyboard Controls

- **Arrow keys**: Navigate menus
- **Enter**: Select menu option
- **ESC/Q**: Exit current menu or application
- **Any key**: Continue from information screens

## Output Files

- Scan results are saved in the `scans/` directory
- Text reports are saved as `scan_results_<ip>_<timestamp>.txt`
- Raw nmap files are saved with `.nmap`, `.gnmap`, and `.xml` extensions

## Development

### Building with Debug Info
```bash
make debug
```

### Cleaning Build Files
```bash
make clean
```

### Installing System-wide
```bash
make install
```

## Troubleshooting

1. **"nmap: command not found"**
   - Install nmap: `sudo apt-get install nmap`

2. **"ncurses.h: No such file"**
   - Install ncurses development library: `sudo apt-get install libncurses5-dev`

3. **Permission denied for nmap**
   - Some nmap scans require root privileges for optimal performance
   - Basic scans work without sudo but may be slower
   - For best results: `sudo ./nmap-tui`

4. **Terminal display issues**
   - Ensure terminal supports colors and has adequate size (minimum 80x24)
   - Try resizing terminal window

## License

This project is open source. Feel free to modify and distribute according to your needs.

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.
