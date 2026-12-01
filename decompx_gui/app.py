"""DecompX desktop application."""
import shutil
import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (QApplication, QDialog, QDockWidget, QFileDialog, QLineEdit, QListWidget,
                               QListWidgetItem, QMainWindow, QMessageBox, QTabWidget, QVBoxLayout)

from decompx_core import ai_engine, analyzer, exporter, textedit
from decompx_core.project_db import ProjectDB
from decompx_core.session import Session

from . import theme, workers
from .widgets.ai_chat_dock import AIChatPanel
from .widgets.decompiler_pane import DecompilerPane
from .widgets.diff_view import DiffView
from .widgets.disasm_view import DisasmView
from .widgets.emu_panel import EmuPanel
from .widgets.function_tree import FunctionTree
from .widgets.hex_editor import HexEditor
from .widgets.struct_editor import StructEditor


class CommandPalette(QDialog):
    def __init__(self, parent, entries):
        super().__init__(parent, Qt.WindowType.Popup)
        self.entries = entries  # [(label, callback)]
        self.resize(620, 420)
        self.query = QLineEdit(placeholderText="Type a command or function name…")
        self.results = QListWidget()
        layout = QVBoxLayout(self)
        layout.addWidget(self.query)
        layout.addWidget(self.results)
        self.query.textChanged.connect(self._update)
        self.query.returnPressed.connect(self._accept)
        self.results.itemActivated.connect(lambda _: self._accept())
        self._update("")
        self.move(parent.geometry().center().x() - 310, parent.geometry().top() + 90)

    def _update(self, text):
        words = text.lower().split()
        self.results.clear()
        for n, (label, _) in enumerate(self.entries):
            if all(w in label.lower() for w in words):
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, n)
                self.results.addItem(item)
                if self.results.count() >= 200:
                    break
        self.results.setCurrentRow(0)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Down, Qt.Key.Key_Up) and self.results.count():
            step = 1 if event.key() == Qt.Key.Key_Down else -1
            self.results.setCurrentRow((self.results.currentRow() + step) % self.results.count())
            return
        super().keyPressEvent(event)

    def _accept(self):
        item = self.results.currentItem()
        if item:
            callback = self.entries[item.data(Qt.ItemDataRole.UserRole)][1]
            self.accept()
            callback()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("DecompX")
        self.resize(1500, 920)
        self.session = None
        self.current = None
        self.loading = False

        self.tree = FunctionTree()
        self.disasm = DisasmView()
        self.hex = HexEditor()
        self.decompiler = DecompilerPane()
        self.structs = StructEditor()
        self.diff = DiffView()
        self.emu = EmuPanel()
        self.chat = AIChatPanel(self.ai_context, self.disasm.current_block_text)

        self.tabs = QTabWidget()
        for widget, label in ((self.disasm, "Disassembly"), (self.hex, "Hex"), (self.decompiler, "Decompiler"),
                              (self.structs, "Structs"), (self.diff, "Diff"), (self.emu, "Emulator")):
            self.tabs.addTab(widget, label)
        self.setCentralWidget(self.tabs)
        self._dock("Explorer", self.tree, Qt.DockWidgetArea.LeftDockWidgetArea, 320)
        self.chat_dock = self._dock("Local AI", self.chat, Qt.DockWidgetArea.RightDockWidgetArea, 340)

        self.tree.function_selected.connect(self.show_function)
        self.tree.address_selected.connect(self.show_address)
        self.tree.offset_selected.connect(self.show_offset)
        self.disasm.comment_requested.connect(self.set_comment)
        self.hex.patched.connect(self.after_patch)
        self.decompiler.renamed.connect(self.after_rename)
        self.decompiler.patched.connect(self.after_patch)
        self.decompiler.pointed.connect(self.point_at)
        self.decompiler.jump.connect(self.jump_to)
        self.tree.edit_text_requested.connect(self.edit_text)
        self.structs.changed.connect(lambda: self.tree.refresh_structs(self.session))
        self.emu.pc_changed.connect(self.disasm.goto)
        self.chat.models.currentTextChanged.connect(
            lambda _: setattr(self.decompiler, "model_name", self.chat.model))

        self.actions_list = []
        file_menu = self.menuBar().addMenu("&File")
        self._action(file_menu, "Open binary…", self.choose_binary, QKeySequence.StandardKey.Open)
        self._action(file_menu, "Open project…", self.choose_project)
        self._action(file_menu, "Save project as…", self.save_project, QKeySequence.StandardKey.Save)
        file_menu.addSeparator()
        self._action(file_menu, "Save patched copy…", self.hex.save_as)
        export_menu = file_menu.addMenu("Export")
        self._action(export_menu, "Export CMake/C++20 project…", self.export_cmake)
        for kind, label, name in (("header", "C header", "types.h"), ("ida", "IDA script", "ida_symbols.py"),
                                  ("ghidra", "Ghidra script", "ghidra_symbols.py"),
                                  ("symbols", "JSON symbol map", "symbols.json")):
            self._action(export_menu, f"Export {label}…", lambda _=False, k=kind, n=name: self.export_text(k, n))
        self._action(export_menu, "Export YARA rule for function…", self.export_yara)
        self._action(file_menu, "Quit", self.close, QKeySequence.StandardKey.Quit)
        view = self.menuBar().addMenu("&View")
        self._action(view, "Command palette", self.palette_open, QKeySequence("Ctrl+P"))
        for i in range(self.tabs.count()):
            self._action(view, f"Show {self.tabs.tabText(i)}",
                         lambda _=False, n=i: self.tabs.setCurrentIndex(n), QKeySequence(f"Ctrl+{i + 1}"))
        view.addAction(self.chat_dock.toggleViewAction())
        analyse = self.menuBar().addMenu("&Analyse")
        self._action(analyse, "Decompile function (local AI)", self.decompile, QKeySequence("F5"))
        self._action(analyse, "Rename function…", self.rename_function, QKeySequence("Ctrl+R"))
        self._action(analyse, "Binary report (entropy, packers, crypto)", self.report)
        self.statusBar().showMessage("Open a binary with Ctrl+O, or drop a file here. All analysis stays local.")
        self.setAcceptDrops(True)
        self.chat.load_models()

    def _dock(self, title, widget, area, width):
        dock = QDockWidget(title, self)
        dock.setWidget(widget)
        widget.setMinimumWidth(240)
        self.addDockWidget(area, dock)
        self.resizeDocks([dock], [width], Qt.Orientation.Horizontal)
        return dock

    def _action(self, menu, text, slot, shortcut=None):
        act = QAction(text, self)
        act.triggered.connect(slot)
        if shortcut is not None:
            act.setShortcut(QKeySequence(shortcut))
        menu.addAction(act)
        self.actions_list.append(act)
        return act

    def error(self, message, title="DecompX"):
        QMessageBox.warning(self, title, message)

    # ---- loading ----
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        path = event.mimeData().urls()[0].toLocalFile()
        if path:
            self.open_binary(path)

    def choose_binary(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open binary")
        if path:
            self.open_binary(path)

    def choose_project(self):
        project, _ = QFileDialog.getOpenFileName(self, "Open project", filter="DecompX project (*.dcx)")
        if not project:
            return
        binary, _ = QFileDialog.getOpenFileName(self, "Binary for this project", str(Path(project).parent))
        if binary:
            self.open_binary(binary, project)

    def open_binary(self, path, project=None, on_loaded=None):
        if self.loading:
            return
        self.loading = True
        self.statusBar().showMessage(f"Analysing {path}…")

        def job(w):
            session = Session(path, project)
            session.analyze(progress=lambda n: w.emit(n))
            return session, analyzer.extract_strings(session.binary, limit=20000)

        def result(value):
            session, strings = value
            self.set_session(session, strings)
            if on_loaded:
                on_loaded()

        def done():
            self.loading = False

        workers.start(job, result, self.error,
                      lambda n: self.statusBar().showMessage(f"Analysing… {n} functions"), done)

    def set_session(self, session, strings):
        self.decompiler.set_function(session, None)
        self.session, self.current = session, None
        b = session.binary
        self.tree.populate(session, strings)
        self.hex.set_session(session)
        self.structs.set_session(session)
        self.diff.set_session(session)
        self.emu.set_function(session, None)
        self.chat.reset()
        self.setWindowTitle(f"DecompX · {b.path.name}")
        self.statusBar().showMessage(f"{b.fmt} {b.arch} · entry 0x{b.entry:x} · {len(session.functions)} functions")
        funcs = session.functions
        first = next((a for a, f in funcs.items() if f.name == "main"),
                     b.entry if b.entry in funcs else next(iter(funcs), None))
        if first is not None:
            self.show_function(first)

    # ---- navigation ----
    def show_function(self, address):
        if not self.session:
            return
        try:
            func = self.session.function(address)
        except ValueError:
            self.show_address(address)
            return
        self.current = func
        self.disasm.show_function(func, self.session)
        self.decompiler.set_function(self.session, func)
        self.emu.set_function(self.session, func)
        self.hex.goto_address(func.address)

    def show_address(self, address):
        self.hex.goto_address(address)
        self.tabs.setCurrentWidget(self.hex)

    def show_offset(self, offset):
        self.hex.goto_offset(offset)
        self.tabs.setCurrentWidget(self.hex)

    def point_at(self, instruction, data):
        """Keep the disassembly and hex views on whatever the decompiled-code cursor is on."""
        self.disasm.goto(instruction)
        self.hex.goto_address(data)

    def jump_to(self, kind, address):
        if kind == "function":
            self.show_function(address)
        else:
            self.show_address(address)

    # ---- edits ----
    def edit_text(self, offset):
        from PySide6.QtWidgets import QInputDialog
        address = self.session.binary.offset_to_va(offset)
        item = textedit.read_string(self.session.binary, address) if address is not None else None
        if not item:
            self.error("That text is not an editable program string (it may be debug data or part of the headers).")
            return
        shown = item.text.encode("unicode_escape").decode()
        new, ok = QInputDialog.getText(self, "Edit text", f"Text at 0x{address:x} (any length):", text=shown)
        if not ok or new == shown:
            return
        try:
            report = textedit.set_string(self.session, address, textedit.unescape(new))
        except ValueError as exc:
            self.error(str(exc))
            return
        self.after_patch()
        self.statusBar().showMessage("; ".join(report) + " · use Save patched copy… to write the file")

    def set_comment(self, address, text):
        self.session.db.comment(address, text)
        self.disasm.show_function(self.current, self.session)
        self.disasm.goto(address)

    def after_patch(self):
        self.session.save_patches()
        address = self.current.address if self.current else None
        self.session.invalidate()
        self.tree.populate(self.session)
        self.hex.set_session(self.session)
        if address is not None:
            try:
                self.current = self.session.function(address)
            except ValueError:
                return
            self.disasm.show_function(self.current, self.session)
            self.decompiler.set_function(self.session, self.current)
            self.emu.set_function(self.session, self.current)
            self.hex.goto_address(address)
        self.statusBar().showMessage(f"{self.edit_count()} edit(s) applied (original file untouched)")

    def edit_count(self):
        """Number of undo steps; one text edit may consist of several byte patches."""
        return len({p.group or -i - 1 for i, p in enumerate(self.session.patcher.undo_stack)})

    def after_rename(self):
        self.tree.populate(self.session)
        if self.current:
            self.show_function(self.current.address)

    def rename_function(self):
        from PySide6.QtWidgets import QInputDialog
        if not self.current:
            return
        name, ok = QInputDialog.getText(self, "Rename function", "New name:", text=self.current.name)
        if ok and name:
            try:
                self.session.rename(self.current.address, name)
            except ValueError as exc:
                self.error(str(exc))
                return
            self.after_rename()

    def decompile(self):
        if self.current:
            self.tabs.setCurrentWidget(self.decompiler)
            self.decompiler.decompile()

    def ai_context(self):
        if not self.session or not self.current:
            return ""
        return ai_engine.function_context(self.session.binary, self.current, self.session.names())

    # ---- project & export ----
    def save_project(self):
        if not self.session:
            return
        self.decompiler.save()
        default = str(self.session.binary.path.with_suffix(".dcx"))
        path, _ = QFileDialog.getSaveFileName(self, "Save project", default, "DecompX project (*.dcx)")
        if not path:
            return
        db = self.session.db
        db.save_patches(self.session.patcher.undo_stack)
        if db.path != ":memory:" and Path(path).resolve() == Path(db.path).resolve():
            self.statusBar().showMessage("Project saved")
            return
        try:
            db.conn.commit()
            if db.path == ":memory:":
                import sqlite3
                target = sqlite3.connect(path)
                db.conn.backup(target)
                target.close()
            else:
                shutil.copyfile(db.path, path)
            self.session.db = ProjectDB(path)
            db.close()
        except Exception as exc:
            self.error(str(exc))
            return
        self.statusBar().showMessage(f"Project saved to {path} (changes now save automatically)")

    def export_cmake(self):
        if not self.session:
            return
        directory = QFileDialog.getExistingDirectory(self, "Export CMake project into")
        if not directory:
            return
        target = Path(directory) / f"{self.session.binary.path.stem}_lifted"
        if target.exists() and QMessageBox.question(
                self, "Export", f"{target} exists. Overwrite generated files?") != QMessageBox.StandardButton.Yes:
            return
        try:
            self.decompiler.save()
            files = exporter.cmake_project(self.session, target)
            self.statusBar().showMessage(f"Wrote {len(files)} files to {target}")
        except (OSError, ValueError) as exc:
            self.error(str(exc))

    def _save_text(self, text, name):
        path, _ = QFileDialog.getSaveFileName(self, "Export", name)
        if path:
            try:
                Path(path).write_text(text, encoding="utf-8")
            except OSError as exc:
                self.error(str(exc))

    def export_text(self, kind, name):
        if self.session:
            try:
                self._save_text(exporter.TEXT_EXPORTS[kind](self.session), name)
            except ValueError as exc:
                self.error(str(exc))

    def export_yara(self):
        if self.current:
            try:
                self._save_text(exporter.yara_rule(self.session, self.current), f"{self.current.name}.yar")
            except ValueError as exc:
                self.error(str(exc))

    def report(self):
        if not self.session:
            return
        b = self.session.binary
        lines = [f"SHA-256 {self.session.sha256}", ""]
        lines += [f"{n:<12} entropy {e:.2f}  ({s} bytes)" for n, e, s in analyzer.section_entropy(b)]
        lines += [""] + (analyzer.detect_packers(b) or ["No packer indicators"])
        lines += [f"{n} at offset 0x{o:x}" for n, o in analyzer.detect_crypto(b)]
        box = QMessageBox(self)
        box.setWindowTitle("Binary report")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setFont(theme.mono(9))
        box.setText("\n".join(lines))
        box.exec()

    def palette_open(self):
        entries = [(a.text().replace("&", "").rstrip("…"), a.trigger) for a in self.actions_list
                   if a.text() != "Command palette"]
        if self.session:
            entries += [(f"Go to {f.name}  0x{a:x}", lambda a=a: self.show_function(a))
                        for a, f in self.session.functions.items()]
        CommandPalette(self, entries).exec()

    def closeEvent(self, event):
        if self.session:
            if self.decompiler.editor.document().isModified():
                self.decompiler.save()
            unsaved = self.session.db.path == ":memory:" and (
                self.session.db.renames() or self.session.db.comments() or self.session.db.structs()
                or self.session.db.lifted() or self.session.patcher.undo_stack)
            if unsaved and QMessageBox.question(
                    self, "Unsaved work", "Quit without saving the project?") != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        self.chat.stop()
        self.decompiler.stop()
        event.accept()


def main():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("DecompX")
    app.setStyle("Fusion")
    app.setStyleSheet(theme.QSS)
    window = MainWindow()
    window.show()
    if len(sys.argv) > 1:
        window.open_binary(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
