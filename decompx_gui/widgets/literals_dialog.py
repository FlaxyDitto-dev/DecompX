"""Table of a function's strings and numbers that can be edited and written into the binary."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QLabel, QMessageBox, QTableWidget, QTableWidgetItem,
                               QVBoxLayout)

from decompx_core import textedit


class LiteralsDialog(QDialog):
    def __init__(self, session, func, parent=None):
        super().__init__(parent)
        self.session, self.func = session, func
        self.setWindowTitle(f"Strings & numbers in {func.name}")
        self.resize(760, 420)
        self.rows = []  # (kind, item, shown value)
        for s in textedit.function_strings(session, func):
            self.rows.append(("string", s, s.text.encode("unicode_escape").decode()))
        for c in textedit.function_constants(session, func):
            self.rows.append(("number", c, str(c.value)))
        self.table = QTableWidget(len(self.rows), 4)
        self.table.setHorizontalHeaderLabels(["Kind", "Address", "Current", "New value (edit me)"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(2, 260)
        for r, (kind, item, shown) in enumerate(self.rows):
            for c, value in enumerate((kind, f"0x{item.address:x}", shown, shown)):
                cell = QTableWidgetItem(value)
                if c < 3:
                    cell.setFlags(Qt.ItemFlag.ItemIsEnabled)
                self.table.setItem(r, c, cell)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Apply | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Apply).clicked.connect(self.apply)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Text may be longer or shorter. Numbers must fit the space the instruction has."))
        layout.addWidget(self.table)
        layout.addWidget(buttons)

    def apply(self):
        report, changed = [], False
        try:
            with self.session.patcher.group():  # all or nothing, undone in one step
                for r, (kind, item, shown) in enumerate(self.rows):
                    new = self.table.item(r, 3).text()
                    if new == shown:
                        continue
                    changed = True
                    if kind == "string":
                        report += textedit.set_string(self.session, item.address, textedit.unescape(new))
                    else:
                        report += textedit.set_constant(self.session, self.session.function(self.func.address),
                                                        item.value, int(new, 0), item.address)
        except ValueError as exc:
            self.session.invalidate()
            QMessageBox.warning(self, "Not applied", str(exc))
            return
        if not changed:
            self.reject()
            return
        QMessageBox.information(self, "Applied", "\n".join(report)
                                + "\n\nUse 'Save patched copy…' to write the new program.")
        self.accept()
