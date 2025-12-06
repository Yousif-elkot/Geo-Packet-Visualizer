from collections import OrderedDict, deque


class LRUCache:
    """
    Stores IP location data.
    If cache is full (capacity), removes the least recently used item (first item).
    """

    def __init__(self, capacity: int = 100):
        self.capacity = capacity
        self.cache = OrderedDict()

    # The retriever:this method allows the outside world to ask for data
    # for the cache:if you access (get) an item , that item is now "Fresh"
    # you must move that item to the end of the line so it doesn't get deleted soon
    def get(self, ip: str):
        # check if the ip is not in self.cache , return None
        if ip not in self.cache:
            return None

        # mark as fresh: if it's there, push it to the far righ of the dict
        self.cache.move_to_end(ip)
        return self.cache[ip]

    # The Saver: this method allows the outside world to save new data
    # for the cache: this is where the "Eviction" happens
    def put(self, ip: str, value: dict):
        # check if the ip is already in the cache,
        # move it to the end
        if ip in self.cache:
            self.cache.move_to_end(ip)

        # inser:save the data
        self.cache[ip] = value
        # check size
        if len(self.cache) > self.capacity:
            self.cache.popitem(
                last=False
            )  # Note: last=True (stack style) , last=False (queue style)


class PacketBuffer:
    """
    Circular buffer to store the last N packets summaries for the UI log.
    """

    def __init__(self, max_size):
        self.buffer = deque(maxlen=max_size)

    # The appender: add a new log message to the bottom of the list
    def add(self, packet_info):
        self.buffer.append(packet_info)

    # the formatter: The GUI textbox is just one big block of text.
    # it doesn't understand "lists", it needs a single string with line breaks
    def get_all(self):
        return "\n".join(
            self.buffer
        )  # this takes the string "\n" and puts it between every item in the list
