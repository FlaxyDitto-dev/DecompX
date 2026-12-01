"""QThreadPool worker so analysis and model streaming never block the UI thread."""
import threading
import traceback

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal


class Signals(QObject):
    progress = Signal(object)
    result = Signal(object)
    error = Signal(str)
    done = Signal()


class Worker(QRunnable):
    _alive: set = set()

    def __init__(self, fn):
        """fn(worker) runs off-thread; it may call worker.emit() and poll worker.cancelled()."""
        super().__init__()
        self.setAutoDelete(False)
        self.fn = fn
        self.signals = Signals()
        self._cancel = threading.Event()

    def cancel(self):
        self._cancel.set()

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def emit(self, value):
        self.signals.progress.emit(value)

    def run(self):
        try:
            value = self.fn(self)
            if not self.cancelled():
                self.signals.result.emit(value)
        except Exception as exc:  # surfaced in the UI
            if not self.cancelled():
                traceback.print_exc()
                self.signals.error.emit(str(exc))
        finally:
            self.signals.done.emit()


def start(fn, result=None, error=None, progress=None, done=None) -> Worker:
    w = Worker(fn)
    for signal, slot in ((w.signals.result, result), (w.signals.error, error),
                         (w.signals.progress, progress), (w.signals.done, done)):
        if slot:
            signal.connect(slot)
    # Keep a reference until queued signals have been delivered.
    Worker._alive.add(w)
    w.signals.done.connect(lambda: Worker._alive.discard(w))
    QThreadPool.globalInstance().start(w)
    return w
