# Geo-Packet Visualizer

A real-time network traffic visualizer that captures packets, resolves their geographic origin, and plots them on an interactive map. This project demonstrates advanced Python threading, producer-consumer patterns, and efficient data structure implementation.

## 🏗 Architecture

To prevent the GUI from freezing during packet capture, this application uses a **Producer-Consumer** pattern.

* **The Backend (Producer):**
    * Runs on a separate background thread (`PacketSniffer` class).
    * Uses **Scapy** to sniff packets and **GeoLite2** to resolve IP locations.
    * Pushes processed data into a thread-safe `queue.Queue`.
* **The Frontend (Consumer):**
    * Built with **CustomTkinter** and **TkinterMapView**.
    * Uses `.after()` to poll the queue every 100ms and update the UI.
* **Why a Queue?**
    * Python's `queue` is atomic and thread-safe, preventing race conditions where the GUI tries to read memory while the sniffer is writing to it.

## 🧠 Data Structures & Algorithms (DSA)

The project utilizes specific DSA concepts to optimize performance in `utils.py`:

1.  **LRU Cache (Least Recently Used):**
    * **Why:** Network traffic often comes from the same IPs repeatedly. Querying the database 1000 times/sec for the same IP is inefficient.
    * **Impl:** Stores IP data. If cache is full (capacity), removes the least recently used item (first item).
2.  **Circular Buffer:**
    * **Why:** To maintain a "Live Feed" log without infinite memory growth.
    * **Impl:** A `deque` with a fixed max size (30) that stores the last N packet
