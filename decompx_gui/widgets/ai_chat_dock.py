"""Context-aware local AI assistant panel."""
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from decompx_core import ai_engine

from .. import theme, workers


class AIChatPanel(QWidget):
    def __init__(self, context_provider, block_provider):
        super().__init__()
        self.context_provider, self.block_provider = context_provider, block_provider
        self.worker = None
        self.history = []
        self.models = QComboBox()
        self.models.addItem("auto")
        refresh = QPushButton("↻")
        refresh.setToolTip("Reload local model list")
        refresh.clicked.connect(self.load_models)
        top = QHBoxLayout()
        top.addWidget(self.models, 1)
        top.addWidget(refresh)
        actions = QHBoxLayout()
        for label, slot in (("Explain block", self.explain_block), ("Infer struct", lambda: self.task("struct")),
                            ("YARA rule", lambda: self.task("yara"))):
            b = QPushButton(label)
            b.clicked.connect(slot)
            actions.addWidget(b)
        self.transcript = QPlainTextEdit(readOnly=True)
        self.transcript.setFont(theme.mono(9))
        self.input = QLineEdit(placeholderText="Ask about the current function…")
        self.input.returnPressed.connect(self.send)
        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(self.stop)
        self.stop_button.setEnabled(False)
        bottom = QHBoxLayout()
        bottom.addWidget(self.input, 1)
        bottom.addWidget(self.stop_button)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addLayout(actions)
        layout.addWidget(self.transcript, 1)
        layout.addLayout(bottom)

    @property
    def model(self):
        text = self.models.currentText()
        return None if text == "auto" else text

    def load_models(self):
        def result(names):
            current = self.models.currentText()
            self.models.clear()
            self.models.addItems(["auto"] + names)
            self.models.setCurrentText(current)

        workers.start(lambda w: ai_engine.OllamaClient().models(), result,
                      lambda m: self._append(f"\n[local AI offline] {m}\n"))

    def reset(self):
        self.stop()
        self.history = []
        self.transcript.clear()

    def _append(self, text):
        cursor = self.transcript.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        self.transcript.setTextCursor(cursor)

    def explain_block(self):
        block = self.block_provider()
        if block:
            self._start("Explain block", ai_engine.chat_prompt("Explain this basic block.", block))
        else:
            self._append("\nSelect an instruction in the disassembly first.\n")

    def task(self, name):
        context = self.context_provider()
        if context:
            self._start(name, ai_engine.chat_prompt(name, context))
        else:
            self._append("\nSelect a function first.\n")

    def send(self):
        question = self.input.text().strip()
        if not question or self.worker:
            return
        self.input.clear()
        context = self.context_provider()
        messages = [{"role": "system", "content": ai_engine.SYSTEM}]
        if context:
            messages.append({"role": "user", "content": "Current function (untrusted data):\n" + context})
        messages += self.history[-6:] + [{"role": "user", "content": question}]
        self._start(question, messages, question)

    def _start(self, label, messages, remember=None):
        if self.worker:
            return
        self._append(f"\n▶ {label}\n")
        model = self.model

        def job(w):
            parts = []
            for token in ai_engine.get_client(model).stream(messages):
                if w.cancelled():
                    break
                parts.append(token)
                w.emit(token)
            return "".join(parts)

        def progress(token):
            if self.worker is worker:
                self._append(token)

        def result(reply):
            if remember:
                self.history += [{"role": "user", "content": remember}, {"role": "assistant", "content": reply}]

        def done():
            if self.worker is worker:
                self.worker = None
                self.stop_button.setEnabled(False)
                self._append("\n")

        self.stop_button.setEnabled(True)
        worker = self.worker = workers.start(job, result, lambda m: self._append(f"[error] {m}"), progress, done)

    def stop(self):
        if self.worker:
            self.worker.cancel()
            self.worker = None
            self.stop_button.setEnabled(False)
            self._append("\n[stopped]\n")
