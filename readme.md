# Classroom Shield 🛡️

Classroom Shield is a terminal-based, real-time network monitoring dashboard designed for educational environments. It allows instructors to passively monitor classroom network traffic and instantly detect when connected devices attempt to access restricted categories of websites (such as social media, unauthorized AI tools, or gaming platforms).

## Features
* **Real-Time Packet Inspection:** Utilizes `scapy` to capture and analyze IP packets on the fly.
* **$O(1)$ Domain Matching:** Implements a reverse-lookup dictionary for ultra-fast, low-overhead IP-to-domain resolution.
* **Responsive Terminal UI:** Powered by `rich`, featuring a 2x2 grid dashboard:
  * **Live Traffic Feed:** Continuous scroll of source and destination IPs.
  * **Active Warnings:** Highlighted alerts when a restricted IP is accessed.
  * **Traffic Analytics:** Live-updating bar chart of the top 10 most accessed destinations.
  * **System Statistics:** Uptime, total packets processed, and total alerts triggered.
* **Lightweight:** Runs entirely in the terminal without the need for heavy web frameworks or database backends.

## Technical Architecture
Classroom Shield operates using a multi-threaded approach:
1. **Background Thread:** Runs a continuous `scapy` sniffer applying Berkeley Packet Filters (BPF) at the OS level to capture only IP traffic, minimizing CPU overhead.
2. **Main Thread:** Manages the `rich.live` context, pulling data from thread-safe `collections.deque` and `collections.Counter` objects to refresh the terminal UI twice per second.

## Prerequisites
* **Operating System:** Windows 10 / 11 (Physical or Virtualized)
* **Python:** Version 3.8 or higher
* **System Drivers:** Npcap (Required for raw socket access on Windows)

## Quick Start
```bash
# Clone the repository
git clone [https://github.com/yourusername/classroom-shield.git](https://github.com/yourusername/classroom-shield.git)
cd classroom-shield

# Install Python dependencies
pip install -r requirements.txt

# Run the application (Must be executed as Administrator)
python shield_ui.py