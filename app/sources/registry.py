from threading import Lock


class SourceRegistry:
    def __init__(self):
        self._sources = {}
        self._lock = Lock()

    def register(self, source):
        source_id = getattr(source, "source_type", "")
        if not source_id:
            raise ValueError("A source type is required")
        with self._lock:
            self._sources[source_id] = source
        return source

    def unregister(self, source_type):
        with self._lock:
            return self._sources.pop(source_type, None)

    def get(self, source_type):
        with self._lock:
            return self._sources.get(source_type)

    def list_sources(self):
        with self._lock:
            return list(self._sources.values())

    def clear(self):
        with self._lock:
            self._sources.clear()
