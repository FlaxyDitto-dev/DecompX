"""Ask before downloading the built-in AI, and show the progress."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QProgressDialog

from decompx_core import local_ai

from .. import workers


def ensure(parent, kind: str, then):
    """Run `then()` once the models for `kind` are present, offering to download them first."""
    try:
        needed = local_ai.missing(kind)
    except local_ai.AIError as exc:
        QMessageBox.warning(parent, "Local AI", str(exc))
        return
    if not needed:
        then()
        return
    answer = QMessageBox.question(
        parent, "Install local AI",
        f"The built-in AI needs a one-time download:\n{local_ai.describe(needed)}\n\n"
        "After that it runs offline on this computer. Download now?")
    if answer != QMessageBox.StandardButton.Yes:
        return
    dialog = QProgressDialog("Starting download…", "Cancel", 0, 100, parent)
    dialog.setWindowTitle("Install local AI")
    dialog.setWindowModality(Qt.WindowModality.WindowModal)
    dialog.setMinimumDuration(0)
    dialog.setAutoClose(False)
    dialog.setAutoReset(False)
    seen = {"step": None}

    def job(w):
        def progress(name, done, total):
            step = (name, done * 100 // max(total, 1))
            if step != seen["step"]:
                seen["step"] = step
                w.emit(step)

        local_ai.install(kind, progress, w.cancelled)

    def progressed(step):
        dialog.setLabelText(f"Downloading {step[0]}")
        dialog.setValue(min(step[1], 100))

    def finished(_):
        dialog.close()
        then()

    def failed(message):
        dialog.close()
        QMessageBox.warning(parent, "Local AI", message)

    worker = workers.start(job, finished, failed, progressed)
    dialog.canceled.connect(worker.cancel)
    dialog.show()
