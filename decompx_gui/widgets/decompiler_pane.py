"""C++20 pseudocode pane with streaming local-model output, inline renaming and parity checks."""
import re

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QAction, QKeySequence, QTextCursor
from PySide6.QtWidgets import (QHBoxLayout, QInputDialog, QLabel, QMessageBox, QPlainTextEdit, QPushButton,
                               QVBoxLayout, QWidget)

from decompx_core import ai_engine, emulator, textedit

from . import ai_install

from .. import theme, workers
from .literals_dialog import LiteralsDialog


class DecompilerPane(QWidget):
    renamed = Signal()
    patched = Signal()
    pointed = Signal(object, object)  # (instruction address, data address) under the text cursor
    jump = Signal(str, object)  # ("data" | "function", address) on Ctrl+click

    def __init__(self):
        super().__init__()
        self.session = self.func = self.worker = None
        self.strings = {}
        self.editor = QPlainTextEdit(placeholderText="Select a function, then Decompile (F5). "
                                                     "Uses the built-in local AI. Edits are saved with the project.")
        self.editor.setFont(theme.mono(11))
        self.highlighter = theme.Highlighter(self.editor.document(), "cpp")
        self.status = QLabel("")
        bar = QHBoxLayout()
        self.run_button = QPushButton("Decompile (F5)")
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        save = QPushButton("Save")
        rename = QPushButton("Rename identifier (F2)")
        name_ai = QPushButton("Suggest function name")
        parity = QPushButton("Parity check…")
        apply = QPushButton("Apply to binary")
        apply.setToolTip("Write your changes to quoted text and numbers into the program")
        literals = QPushButton("Strings && numbers…")
        second = QHBoxLayout()
        for button, slot in ((self.run_button, self.decompile), (self.stop_button, self.stop), (save, self.save),
                             (rename, self.rename_identifier), (name_ai, self.suggest_name), (parity, self.parity),
                             (apply, self.apply_to_binary), (literals, self.edit_literals)):
            button.clicked.connect(slot)
            (second if button in (apply, literals) else bar).addWidget(button)
        bar.addStretch(1)
        second.addStretch(1)
        second.addWidget(self.status)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(bar)
        layout.addLayout(second)
        layout.addWidget(self.editor)
        act = QAction("Rename identifier", self)
        act.setShortcut(QKeySequence("F2"))
        act.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        act.triggered.connect(self.rename_identifier)
        self.addAction(act)
        self.editor.cursorPositionChanged.connect(self._point)
        self.editor.viewport().installEventFilter(self)

    def set_function(self, session, func):
        if self.worker:
            self.stop()
        elif self.session and self.func and self.editor.document().isModified():
            self.save()
        self.session, self.func = session, func
        self.strings = {s.text: s for s in textedit.function_strings(session, func)} if func else {}
        self.editor.setPlainText(session.db.lifted().get(func.address, "") if func else "")
        self.editor.document().setModified(False)
        self.status.setText(func.name if func else "")

    # ---- linking code to the binary ----
    def _target_at(self, cursor):
        """("data", TextRef) for a quoted string, ("function", address) for a known name, else None."""
        if not self.func:
            return None
        line, column = cursor.block().text(), cursor.positionInBlock()
        for m in re.finditer(r'"(?:\\.|[^"\\])*"', line):
            if m.start() <= column <= m.end():
                item = self.strings.get(textedit.literal_value(m.group()))
                return ("data", item) if item else None
        for m in re.finditer(r"[A-Za-z_]\w*", line):
            if m.start() <= column <= m.end():
                for address, name in self.session.names().items():
                    if name == m.group() and address != self.func.address:
                        return "function", address
        return None

    def _point(self):
        if self.worker:
            return
        target = self._target_at(self.editor.textCursor())
        if target and target[0] == "data":
            item = target[1]
            self.status.setText(f"string at 0x{item.address:x}, used at 0x{item.code_refs[0]:x} · Ctrl+click to open")
            self.pointed.emit(item.code_refs[0], item.address)
        elif target:
            self.status.setText(f"function at 0x{target[1]:x} · Ctrl+click to open")

    def eventFilter(self, obj, event):
        if (event.type() == QEvent.Type.MouseButtonRelease
                and event.modifiers() & Qt.KeyboardModifier.ControlModifier):
            target = self._target_at(self.editor.cursorForPosition(event.position().toPoint()))
            if target:
                kind, value = target
                self.jump.emit(kind, value.address if kind == "data" else value)
                return True
        return super().eventFilter(obj, event)

    # ---- writing edits into the program ----
    def apply_to_binary(self):
        if not self.func or self.worker:
            return
        session, func, code = self.session, self.func, self.editor.toPlainText()
        before = session.db.baselines().get(func.address)
        if not before:
            QMessageBox.information(self, "Apply to binary",
                                    "There is no unedited AI output to compare with. Decompile (F5) first and then "
                                    "edit the text, or use 'Strings & numbers…'.")
            return
        self.save()
        applied, problems = textedit.apply_code_edits(session, func, before, code)
        if applied and not problems:
            session.db.save_baseline(func.address, code)
        lines = applied + [f"NOT applied: {p}" for p in problems]
        if applied:
            lines.append("\nThe file on disk is unchanged until you use 'Save patched copy…' (Hex tab or File menu).")
        QMessageBox.information(self, "Apply to binary", "\n".join(lines) or "No changes to quoted text or numbers.")
        if applied:
            self.patched.emit()

    def edit_literals(self):
        if self.func and not self.worker:
            if LiteralsDialog(self.session, self.func, self).exec():
                self.patched.emit()

    def save(self):
        if self.session and self.func:
            self.session.db.save_lifted(self.func.address, self.editor.toPlainText(), "user")
            self.editor.document().setModified(False)

    def _busy(self, busy):
        self.run_button.setEnabled(not busy)
        self.stop_button.setEnabled(busy)
        self.editor.setReadOnly(busy)

    def _append(self, text):
        cursor = self.editor.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        self.editor.setTextCursor(cursor)

    def decompile(self):
        if not self.func or self.worker:
            return
        func = self.func
        asm = ai_engine.function_context(self.session.binary, func, self.session.names()).asm
        ai_install.ensure(self, "decompiler" if asm else "assistant",
                          lambda: self.func is func and self._decompile())

    def _decompile(self):
        if not self.func or self.worker:
            return
        session, func = self.session, self.func
        context = ai_engine.function_context(session.binary, func, session.names())
        previous = self.editor.toPlainText()

        def job(w):
            client = ai_engine.get_client()
            w.emit(("model", client.model))
            code = ai_engine.decompile(client, context, on_token=lambda t: w.emit(("token", t)),
                                       on_stage=lambda s: w.emit(("stage", s)), cancelled=w.cancelled)
            return code, client.model

        def progress(event):
            if self.worker is not worker:
                return
            kind, value = event
            if kind == "token":
                self._append(value)
            elif kind == "stage":
                self.editor.clear()
                self.status.setText(f"{self.status.text().split(' · ')[0]} · {value} pass…")
            else:
                self.status.setText(value)

        def result(value):
            code, model = value
            session.db.save_lifted(func.address, code, model)
            session.db.save_baseline(func.address, code)
            if self.func is func:
                self.editor.setPlainText(code)
                self.editor.document().setModified(False)
                self.status.setText(f"{model} · unverified AI output")

        def error(message):
            if self.worker is worker:
                self.editor.setPlainText(previous)
                self.status.setText("failed")
                QMessageBox.warning(self, "Local AI", message)

        def done():
            if self.worker is worker:
                self.worker = None
                self._busy(False)

        self._busy(True)
        self.status.setText("connecting…")
        worker = self.worker = workers.start(job, result, error, progress, done)

    def stop(self):
        if self.worker:
            self.worker.cancel()
            self.worker = None
            self._busy(False)
            self.editor.setPlainText(self.session.db.lifted().get(self.func.address, ""))
            self.editor.document().setModified(False)
            self.status.setText("stopped")

    def rename_identifier(self):
        cursor = self.editor.textCursor()
        cursor.select(QTextCursor.SelectionType.WordUnderCursor)
        old = cursor.selectedText()
        if not re.fullmatch(r"[A-Za-z_]\w*", old) or self.worker:
            return
        new, ok = QInputDialog.getText(self, "Rename", f"Rename '{old}' to:", text=old)
        if not ok or new == old or not re.fullmatch(r"[A-Za-z_]\w*", new):
            return
        code = re.sub(rf"\b{re.escape(old)}\b", new, self.editor.toPlainText())
        self.editor.setPlainText(code)
        self.save()
        if self.func and old == self.func.name:
            self.session.rename(self.func.address, new)
            self.renamed.emit()

    def suggest_name(self):
        if self.func:
            ai_install.ensure(self, "assistant", self._suggest_name)

    def _suggest_name(self):
        if not self.func:
            return
        session, func = self.session, self.func
        context = ai_engine.function_context(session.binary, func, session.names())

        def result(name):
            if not name:
                self.status.setText("model returned no usable name")
                return
            new, ok = QInputDialog.getText(self, "Suggested name", f"Rename {func.name} to:", text=name)
            if ok and new:
                try:
                    session.rename(func.address, new)
                    self.renamed.emit()
                except ValueError as exc:
                    QMessageBox.warning(self, "Rename", str(exc))

        self.status.setText("asking local model…")
        workers.start(lambda w: ai_engine.suggest_name(ai_engine.get_client(), context, w.cancelled),
                      result, lambda m: QMessageBox.warning(self, "Local AI", m))

    def parity(self):
        if not self.func:
            return
        source = self.editor.toPlainText()
        text, ok = QInputDialog.getText(self, "Parity check",
                                        "C++ function name, argument count, return bits:", text=f"{self.func.name}, 1, 32")
        if not ok:
            return
        try:
            name, n_args, bits = [p.strip() for p in text.split(",")]
            n_args, bits = int(n_args), int(bits)
        except ValueError:
            QMessageBox.warning(self, "Parity", "Expected: name, argument count, return bits")
            return
        confirm = QMessageBox.question(
            self, "Run native code?",
            "This compiles the C++ in this pane and RUNS it on your computer (not sandboxed).\n"
            "AI output derived from an untrusted binary may be hostile.\n\nHave you reviewed the code?",
            defaultButton=QMessageBox.StandardButton.No)
        if confirm != QMessageBox.StandardButton.Yes:
            return
        binary, address = self.session.binary, self.func.address

        def result(r):
            lines = [f"{r.trials} trials, {len(r.mismatches)} mismatches"]
            lines += [f"args={a} machine={e:#x} c++={n:#x}" for a, e, n in r.mismatches[:8]] + r.errors[:3]
            QMessageBox.information(self, "PARITY OK" if r.passed else "Parity FAILED", "\n".join(lines))
            self.status.setText("parity ok" if r.passed else "parity failed")

        self.status.setText("fuzzing…")
        workers.start(lambda w: emulator.parity_check(binary, address, source, name, n_args, bits, allow_native=True),
                      result, lambda m: QMessageBox.warning(self, "Parity", m))
