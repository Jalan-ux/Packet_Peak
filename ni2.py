import tkinter as tk
from tkinter import ttk, scrolledtext
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, DNSRR, ARP, ICMP, Raw
import threading
import datetime

class PacketSnifferGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PacketPeek - Network Traffic Analyzer")
        self.root.geometry("1000x700")
        
        # Variables
        self.is_sniffing = False
        self.sniffer_thread = None
        self.captured_packets = []
        
        # Configure style
        style = ttk.Style()
        style.configure("TButton", padding=6)
        
        self.setup_ui()
    
    def setup_ui(self):
        # Title
        title_label = tk.Label(
            self.root, 
            text="PacketPeek - Network Traffic Analyzer", 
            font=("Arial", 16, "bold"),
            bg="#2c3e50",
            fg="white",
            pady=10
        )
        title_label.pack(fill=tk.X)
        
        # Control Frame
        control_frame = tk.Frame(self.root, pady=10)
        control_frame.pack(fill=tk.X)
        
        self.start_btn = tk.Button(
            control_frame,
            text="▶ Start Capture",
            command=self.start_capture,
            bg="#27ae60",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=20,
            pady=5
        )
        self.start_btn.pack(side=tk.LEFT, padx=10)
        
        self.stop_btn = tk.Button(
            control_frame,
            text="⬛ Stop Capture",
            command=self.stop_capture,
            bg="#e74c3c",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=20,
            pady=5,
            state=tk.DISABLED
        )
        self.stop_btn.pack(side=tk.LEFT, padx=10)
        
        self.clear_btn = tk.Button(
            control_frame,
            text="🗑 Clear",
            command=self.clear_packets,
            bg="#95a5a6",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=20,
            pady=5
        )
        self.clear_btn.pack(side=tk.LEFT, padx=10)
        
        self.status_label = tk.Label(
            control_frame,
            text="Status: Ready",
            font=("Arial", 10),
            fg="#7f8c8d"
        )
        self.status_label.pack(side=tk.LEFT, padx=20)
        
        # Packet count label
        self.count_label = tk.Label(
            control_frame,
            text="Packets: 0",
            font=("Arial", 10, "bold"),
            fg="#3498db"
        )
        self.count_label.pack(side=tk.RIGHT, padx=10)
        
        # Main content frame
        main_frame = tk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Left frame - Packet List
        left_frame = tk.Frame(main_frame)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        tk.Label(
            left_frame,
            text="Captured Packets",
            font=("Arial", 11, "bold")
        ).pack(anchor=tk.W, pady=5)
        
        # Packet listbox with scrollbar
        list_frame = tk.Frame(left_frame)
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        scrollbar = tk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.packet_listbox = tk.Listbox(
            list_frame,
            yscrollcommand=scrollbar.set,
            font=("Courier", 10, "bold"),
            selectmode=tk.SINGLE,
            bg="#f8f9fa",
            fg="#000000"
        )
        self.packet_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.packet_listbox.yview)
        
        self.packet_listbox.bind('<<ListboxSelect>>', self.on_packet_select)
        
        # Right frame - Packet Details
        right_frame = tk.Frame(main_frame, width=400)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, padx=(10, 0))
        right_frame.pack_propagate(False)
        
        tk.Label(
            right_frame,
            text="Packet Details",
            font=("Arial", 11, "bold")
        ).pack(anchor=tk.W, pady=5)
        
        self.details_text = scrolledtext.ScrolledText(
            right_frame,
            wrap=tk.WORD,
            font=("Arial", 10),
            bg="#ffffff",
            relief=tk.SOLID,
            borderwidth=1
        )
        self.details_text.pack(fill=tk.BOTH, expand=True)
        
        # Configure text tags for styling
        self.details_text.tag_configure("heading", font=("Arial", 11, "bold"), foreground="#2c3e50")
        self.details_text.tag_configure("subheading", font=("Arial", 10, "bold"), foreground="#34495e")
        self.details_text.tag_configure("info", font=("Arial", 9), foreground="#7f8c8d")
        self.details_text.tag_configure("highlight", font=("Arial", 10), foreground="#e74c3c", background="#fff3cd")
    
    def start_capture(self):
        self.is_sniffing = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_label.config(text="Status: Capturing...", fg="#27ae60")
        
        # Start sniffing in a separate thread
        self.sniffer_thread = threading.Thread(target=self.sniff_packets, daemon=True)
        self.sniffer_thread.start()
    
    def stop_capture(self):
        self.is_sniffing = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.status_label.config(text="Status: Stopped", fg="#e74c3c")
    
    def clear_packets(self):
        self.captured_packets = []
        self.packet_listbox.delete(0, tk.END)
        self.details_text.delete(1.0, tk.END)
        self.count_label.config(text="Packets: 0")
    
    def sniff_packets(self):
        # Sniff packets - this will run until is_sniffing becomes False
        def packet_handler(packet):
            if self.is_sniffing:
                self.process_packet(packet)
            else:
                return True  # Stop sniffing
        
        try:
            sniff(prn=packet_handler, store=False, stop_filter=lambda x: not self.is_sniffing)
        except Exception as e:
            self.root.after(0, lambda: self.status_label.config(
                text=f"Error: {str(e)[:50]}", 
                fg="#e74c3c"
            ))
            self.root.after(0, lambda: self.stop_btn.config(state=tk.DISABLED))
            self.root.after(0, lambda: self.start_btn.config(state=tk.NORMAL))
    
    def process_packet(self, packet):
        # Store packet
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.captured_packets.append((timestamp, packet))
        
        # Create display string
        display_str = self.get_packet_summary(packet, timestamp)
        
        # Update GUI in main thread
        self.root.after(0, lambda: self.add_packet_to_list(display_str))
        self.root.after(0, lambda: self.count_label.config(
            text=f"Packets: {len(self.captured_packets)}"
        ))
    
    def get_packet_summary(self, packet, timestamp):
        """Create a one-line summary of the packet"""
        summary = f"[{timestamp}] "
        
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            if TCP in packet:
                summary += f"TCP {src_ip}:{packet[TCP].sport} → {dst_ip}:{packet[TCP].dport}"
            elif UDP in packet:
                if DNS in packet:
                    summary += f"DNS Query/Response"
                else:
                    summary += f"UDP {src_ip}:{packet[UDP].sport} → {dst_ip}:{packet[UDP].dport}"
            elif ICMP in packet:
                summary += f"ICMP {src_ip} → {dst_ip}"
            else:
                summary += f"IP {src_ip} → {dst_ip}"
        elif ARP in packet:
            summary += f"ARP: {packet[ARP].psrc} → {packet[ARP].pdst}"
        else:
            summary += "Other Protocol"
        
        return summary
    
    def add_packet_to_list(self, display_str):
        self.packet_listbox.insert(tk.END, display_str)
        self.packet_listbox.see(tk.END)  # Auto-scroll to latest
    
    def on_packet_select(self, event):
        selection = self.packet_listbox.curselection()
        if selection:
            index = selection[0]
            timestamp, packet = self.captured_packets[index]
            self.display_packet_details(packet, timestamp)
    
    def display_packet_details(self, packet, timestamp):
        """Display detailed packet information in simple language"""
        self.details_text.delete(1.0, tk.END)
        
        # Simple Explanation Section
        self.details_text.insert(tk.END, "📋 SIMPLE EXPLANATION\n", "heading")
        self.details_text.insert(tk.END, "─" * 50 + "\n\n")
        
        explanation = self.get_simple_explanation(packet)
        self.details_text.insert(tk.END, explanation + "\n\n")
        
        # Technical Details Section
        self.details_text.insert(tk.END, "🔧 TECHNICAL DETAILS\n", "heading")
        self.details_text.insert(tk.END, "─" * 50 + "\n\n")
        
        self.details_text.insert(tk.END, f"Timestamp: {timestamp}\n", "info")
        self.details_text.insert(tk.END, f"Packet Size: {len(packet)} bytes\n\n", "info")
        
        # Layer-by-layer details
        if IP in packet:
            self.details_text.insert(tk.END, "IP Layer:\n", "subheading")
            self.details_text.insert(tk.END, f"  Source IP: {packet[IP].src}\n")
            self.details_text.insert(tk.END, f"  Destination IP: {packet[IP].dst}\n")
            self.details_text.insert(tk.END, f"  Protocol: {packet[IP].proto}\n")
            self.details_text.insert(tk.END, f"  TTL: {packet[IP].ttl}\n\n")
        
        if TCP in packet:
            self.details_text.insert(tk.END, "TCP Layer:\n", "subheading")
            self.details_text.insert(tk.END, f"  Source Port: {packet[TCP].sport}\n")
            self.details_text.insert(tk.END, f"  Destination Port: {packet[TCP].dport}\n")
            self.details_text.insert(tk.END, f"  Flags: {packet[TCP].flags}\n")
            self.details_text.insert(tk.END, f"  Sequence: {packet[TCP].seq}\n\n")
        
        if UDP in packet:
            self.details_text.insert(tk.END, "UDP Layer:\n", "subheading")
            self.details_text.insert(tk.END, f"  Source Port: {packet[UDP].sport}\n")
            self.details_text.insert(tk.END, f"  Destination Port: {packet[UDP].dport}\n")
            self.details_text.insert(tk.END, f"  Length: {packet[UDP].len}\n\n")
        
        if DNS in packet:
            self.details_text.insert(tk.END, "DNS Layer:\n", "subheading")
            if packet.haslayer(DNSQR):
                self.details_text.insert(tk.END, f"  Query: {packet[DNSQR].qname.decode()}\n")
            if packet.haslayer(DNSRR):
                self.details_text.insert(tk.END, f"  Response: {packet[DNSRR].rdata}\n")
            self.details_text.insert(tk.END, "\n")
        
        if ARP in packet:
            self.details_text.insert(tk.END, "ARP Layer:\n", "subheading")
            self.details_text.insert(tk.END, f"  Operation: {packet[ARP].op}\n")
            self.details_text.insert(tk.END, f"  Source MAC: {packet[ARP].hwsrc}\n")
            self.details_text.insert(tk.END, f"  Source IP: {packet[ARP].psrc}\n")
            self.details_text.insert(tk.END, f"  Destination MAC: {packet[ARP].hwdst}\n")
            self.details_text.insert(tk.END, f"  Destination IP: {packet[ARP].pdst}\n\n")
        
        if ICMP in packet:
            self.details_text.insert(tk.END, "ICMP Layer:\n", "subheading")
            self.details_text.insert(tk.END, f"  Type: {packet[ICMP].type}\n")
            self.details_text.insert(tk.END, f"  Code: {packet[ICMP].code}\n\n")
    
    def get_simple_explanation(self, packet):
        """Generate human-readable explanation of what the packet does"""
        
        if DNS in packet and packet.haslayer(DNSQR):
            domain = packet[DNSQR].qname.decode().rstrip('.')
            return f"🌐 Your computer is asking a DNS server:\n   'What is the IP address for {domain}?'\n\n   This happens when you try to visit a website - your computer needs to convert the website name into an IP address."
        
        if DNS in packet and packet.haslayer(DNSRR):
            return f"🌐 A DNS server is responding with the IP address for a website you're trying to visit.\n\n   Now your computer knows where to send the request."
        
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            src_ip = packet[IP].src if IP in packet else "unknown"
            dst_ip = packet[IP].dst if IP in packet else "unknown"
            
            # Common ports
            port_services = {
                80: "HTTP (web browsing)",
                443: "HTTPS (secure web browsing)",
                22: "SSH (secure remote connection)",
                21: "FTP (file transfer)",
                25: "SMTP (email sending)",
                53: "DNS",
                3389: "Remote Desktop",
                8080: "HTTP alternate"
            }
            
            service = port_services.get(dst_port, f"service on port {dst_port}")
            
            if packet[TCP].flags.S and not packet[TCP].flags.A:
                return f"🔌 Your computer is trying to START a connection to {dst_ip}\n   for {service}.\n\n   This is like knocking on a door before entering."
            elif packet[TCP].flags.S and packet[TCP].flags.A:
                return f"🔌 A server at {src_ip} is ACCEPTING your connection request.\n\n   The door is opening!"
            elif packet[TCP].flags.F:
                return f"🔌 Your computer or the server is CLOSING the connection.\n\n   The conversation is ending."
            elif packet[TCP].flags.P:
                return f"📤 Your computer is SENDING data to {dst_ip}\n   using {service}.\n\n   This could be a request for a webpage, submitting a form, or sending any data."
            else:
                return f"🔄 Data is being exchanged between your computer and {dst_ip}\n   using {service}."
        
        if UDP in packet:
            dst_port = packet[UDP].dport
            if dst_port == 53:
                return "🌐 This is a DNS query - your computer is looking up a website's IP address."
            else:
                return f"📡 Your computer is sending/receiving UDP data on port {dst_port}.\n\n   UDP is a fast but less reliable protocol often used for streaming, gaming, or voice calls."
        
        if ARP in packet:
            if packet[ARP].op == 1:
                return f"📡 Your computer is asking on the local network:\n   'Who has IP address {packet[ARP].pdst}?'\n\n   This helps find devices on your local network."
            else:
                return f"📡 A device is announcing:\n   'I have IP {packet[ARP].psrc} and my MAC address is {packet[ARP].hwsrc}'\n\n   This helps devices communicate on your local network."
        
        if ICMP in packet:
            if packet[ICMP].type == 8:
                return f"🏓 Your computer is sending a PING to {packet[IP].dst}\n\n   This tests if the other computer is reachable and how long it takes."
            elif packet[ICMP].type == 0:
                return f"🏓 A computer at {packet[IP].src} responded to your PING.\n\n   It's alive and reachable!"
            else:
                return f"⚠️ An ICMP message (type {packet[ICMP].type}) - usually an error or status message from a network device."
        
        return "📦 This is a network packet. It contains data being sent between your computer and another device on the network."


def main():
    root = tk.Tk()
    app = PacketSnifferGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
