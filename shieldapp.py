import threading
import time
from collections import deque, Counter
from scapy.all import sniff, IP
from rich.live import Live
from rich.layout import Layout
from rich.panel import Panel
from rich.text import Text

# ---------------------------------------------------------
# 1. Configuration & Data Structures
# ---------------------------------------------------------
blacklist = {
    "facebook.com": "157.240.22.35",
    "twitter.com": "104.244.42.1",
    "instagram.com": "157.240.22.174",
    "tiktok.com": "104.16.124.96",
    "discord.com": "162.159.135.232",
    "youtube.com": "142.250.190.46",
    "netflix.com": "54.237.226.164",
    "roblox.com": "128.116.114.3",
    "fortnite.com": "104.18.23.109",
    "chatgpt.com": "104.18.37.228"
}

ip_to_domain = {ip: domain for domain, ip in blacklist.items()}

# Thread-safe data structures for the UI to read from
MAX_SCROLL_ITEMS = 15
packet_log = deque(maxlen=MAX_SCROLL_ITEMS)
alert_log = deque(maxlen=MAX_SCROLL_ITEMS)
destination_counts = Counter()

# Global stats
stats = {"total_packets": 0, "total_alerts": 0, "start_time": time.time()}

# ---------------------------------------------------------
# 2. Network Sniffing (Background Thread)
# ---------------------------------------------------------
def analyze_packet(packet):
    """Callback for Scapy: Processes packets and updates UI data."""
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        
        stats["total_packets"] += 1
        
        # 1. Update Packet Log (Upper-Left)
        packet_log.append(f"[green]{src}[/green] -> [cyan]{dst}[/cyan]")
        
        # 2. Update Chart Data (Lower-Left)
        # If the IP is in our blacklist, use the domain name, otherwise use the IP
        target_name = ip_to_domain.get(dst, dst)
        destination_counts[target_name] += 1
        
        # 3. Update Alerts (Upper-Right)
        if dst in ip_to_domain:
            stats["total_alerts"] += 1
            domain = ip_to_domain[dst]
            timestamp = time.strftime("%H:%M:%S")
            alert_log.append(f"[bold red][{timestamp}] ALERT:[/bold red] {src} accessed {domain}")

def start_sniffer():
    """Runs scapy sniff in a separate thread so it doesn't block the UI."""
    sniff(filter="ip", prn=analyze_packet, store=False)

# ---------------------------------------------------------
# 3. Terminal UI Generation (Main Thread)
# ---------------------------------------------------------
def generate_layout() -> Layout:
    """Defines the 2x2 grid structure."""
    layout = Layout()
    layout.split_column(
        Layout(name="upper"),
        Layout(name="lower")
    )
    layout["upper"].split_row(
        Layout(name="upper_left"),
        Layout(name="upper_right")
    )
    layout["lower"].split_row(
        Layout(name="lower_left"),
        Layout(name="lower_right")
    )
    return layout

def update_ui(layout: Layout):
    """Populates the 4 quadrants with the latest data."""
    
    # --- UPPER LEFT: Continuous Scroll ---
    if not packet_log:
        pkt_content = "Waiting for network traffic..."
    else:
        pkt_content = "\n".join(packet_log)
    layout["upper_left"].update(Panel(pkt_content, title="Live Traffic (Source -> Dest)"))

    # --- UPPER RIGHT: Active Warnings ---
    if not alert_log:
        alert_content = "[green]No active warnings. Network is secure.[/green]"
    else:
        alert_content = "\n".join(alert_log)
    layout["upper_right"].update(Panel(alert_content, title="Active Warnings", border_style="red"))

    # --- LOWER LEFT: Bar Chart ---
    chart_lines = []
    top_10 = destination_counts.most_common(10)
    if top_10:
        # Dynamic scaling so the bars don't break the terminal width
        max_count = top_10[0][1]
        scale = max_count / 30 if max_count > 30 else 1
        
        for name, count in top_10:
            bar_length = int(count / scale)
            bar = "█" * bar_length
            # Truncate long IPs/names for clean formatting
            chart_lines.append(f"{name[:15]:<15} | [yellow]{bar}[/yellow] ({count})")
    
    chart_content = "\n".join(chart_lines) if chart_lines else "Gathering data..."
    layout["lower_left"].update(Panel(chart_content, title="Top 10 Destinations (Frequency)"))

    # --- LOWER RIGHT: System Status ---
    uptime = int(time.time() - stats["start_time"])
    status_content = (
        f"Uptime: {uptime} seconds\n"
        f"Total Packets Captured: {stats['total_packets']}\n"
        f"Total Alerts Triggered: [red]{stats['total_alerts']}[/red]\n"
        f"Unique Destinations: {len(destination_counts)}"
    )
    layout["lower_right"].update(Panel(status_content, title="System Statistics", border_style="blue"))

# ---------------------------------------------------------
# 4. Main Execution
# ---------------------------------------------------------
def main():
    # Start the packet sniffer in the background
    sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()

    layout = generate_layout()

    # Launch the Live UI. Refreshes 2 times per second.
    try:
        with Live(layout, refresh_per_second=2, screen=True):
            while True:
                update_ui(layout)
                time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nClassroom Shield Dashboard closed gracefully.")

if __name__ == "__main__":
    main()