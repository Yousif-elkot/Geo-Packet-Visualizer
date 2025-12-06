import threading
import queue
import time
import customtkinter as ctk
from tkintermapview import TkinterMapView
from scapy.all import sniff, IP, TCP, UDP
from geolite2 import geolite2

# Import the classes
from utils import LRUCache, PacketBuffer


class PacketSniffer(threading.Thread):
    def __init__(self, data_queue):
        super().__init__()
        self.data_queue = data_queue
        self.running = True  # will use to stop the thread later
        # initialize the GeoIP reader
        self.geo_reader = geolite2.reader()
        # initialize the Cache
        self.cache = LRUCache(capacity=500)

    # the helper method:handles the "Ask cache-> if missing,ask database" logic
    def get_geoip(self, ip):
        # check cache
        cached_data = self.cache.get(ip)
        if cached_data:
            return cached_data
        # Database lookup
        try:
            match = self.geo_reader.get(ip)
            if match is None:
                return None

            # extract the match data
            lat = match["location"]["latitude"]
            lon = match["location"]["longitude"]
            city = match.get("city", {}).get("names", {}).get("en", "Unknown")
            location = {"lat": lat, "lon": lon, "city": city}
            self.cache.put(ip, location)
            return location
        except Exception:
            pass
        return None

    def packet_callback(self, packet):
        # safety check
        if not self.running:
            return
        # filter check if ip in packet
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            geo_data = self.get_geoip(
                src_ip
            )  # we map the source to see who is talking to us

            # push to Queue
            packet_data = {"src": src_ip, "dst": dst_ip, "geo": geo_data}
            self.data_queue.put(packet_data)

    # main loop(run)
    def run(self):
        print("Sniffer started....")
        sniff(filter="ip", prn=self.packet_callback, store=0)


class App(ctk.CTk):
    def __init__(self):
        super().__init__()

        # window properties
        self.title("Geo-Packet Visualizer")
        self.geometry("1100x700")

        # data setup
        self.queue = queue.Queue()
        self.buffer = PacketBuffer(max_size=30)

        # fix the lag
        self.drawn_ips = set()

        # grid layout
        self.grid_columnconfigure(0, weight=3)  # map column
        self.grid_columnconfigure(1, weight=1)  # sidebar column
        self.grid_rowconfigure(0, weight=1)

        # helper calls
        self._setup_map()
        self._setup_sidebar()

        # start the backend
        self.sniffer = PacketSniffer(self.queue)  # create the thread
        self.sniffer.daemon = (
            True  # this ensures the thread dies when we close the window
        )
        self.sniffer.start()

        # start the Update loop
        self.after(100, self.update_ui)  # this starts the polling cycle

    def _setup_map(self):
        self.map_widget = TkinterMapView(self, corner_radius=0)
        self.map_widget.grid(row=0, column=0, sticky="nsew")
        self.map_widget.set_tile_server(
            "https://mt0.google.com/vt/lyrs=m&hl=en&x={x}&y={y}&z={z}&s=Ga", max_zoom=22
        )
        self.map_widget.set_position(30.0, 31.0)  # set start pos in egypt (cairo/delta)
        self.map_widget.set_zoom(6)

    def _setup_sidebar(self):
        # create frame to hold the label and box
        self.sidebar = ctk.CTkFrame(self, corner_radius=0)
        self.sidebar.grid(row=0, column=1, sticky="nsew")

        self.log_label = ctk.CTkLabel(
            self.sidebar, text="Live Traffic", font=("Arial", 16, "bold")
        )
        self.log_label.pack(pady=10)

        self.log_box = ctk.CTkTextbox(self.sidebar)
        self.log_box.pack(fill="both", expand=True, padx=5, pady=5)

    # The consumer Loop
    def update_ui(self):
        data_processed = False  # flag to track if we have new data

        # 1. process a batch of items (Logic Only)
        for _ in range(10):
            try:
                # process all items in queue
                data = self.queue.get_nowait()

                # update the buffer
                log_msg = f"[{data['src']}] -> {data['dst']}"
                self.buffer.add(log_msg)

                # update map (only if we have location)
                if data["geo"] and data["src"] not in self.drawn_ips:
                    # crate a marker text
                    marker_text = f"{data['src']}\n{data['geo']['city']}"
                    self.map_widget.set_marker(
                        data["geo"]["lat"], data["geo"]["lon"], text=marker_text
                    )

                    # remmber that we drew this ip
                    self.drawn_ips.add(data["src"])

                data_processed = True

            except queue.Empty:
                break

            # refresh the textbox with the new buffer content
            if data_processed:
                self.log_box.delete("1.0", "end")
                self.log_box.insert("end", self.buffer.get_all())

            self.after(100, self.update_ui)


if __name__ == "__main__":
    app = App()
    app.mainloop()
