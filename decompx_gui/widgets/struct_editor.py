"""Interactive struct/enum builder with live offset visualisation."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QPlainTextEdit,
                               QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from decompx_core import structs

from .. import theme


class StructEditor(QWidget):
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.session = None
        self._loading = False
        self.names = QListWidget()
        self.names.currentTextChanged.connect(self._load)
        self.name = QLineEdit(placeholderText="Name")
        self.kind = QComboBox()
        self.kind.addItems(["struct", "enum"])
        self.packed = QCheckBox("packed")
        self.table = QTableWidget(0, 5)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.preview = QPlainTextEdit(readOnly=True)
        self.preview.setFont(theme.mono())
        self.highlighter = theme.Highlighter(self.preview.document(), "cpp")
        self.message = QLabel("")
        self.message.setWordWrap(True)

        top = QHBoxLayout()
        for w in (self.name, self.kind, self.packed):
            top.addWidget(w)
        buttons = QHBoxLayout()
        for label, slot in (("New", self.new), ("Add field", self.add_field), ("Remove field", self.remove_field),
                            ("Save", self.save), ("Delete", self.delete)):
            b = QPushButton(label)
            b.clicked.connect(slot)
            buttons.addWidget(b)
        middle = QWidget()
        v = QVBoxLayout(middle)
        v.addLayout(top)
        v.addWidget(self.table, 2)
        v.addLayout(buttons)
        v.addWidget(self.message)
        v.addWidget(self.preview, 1)
        split = QSplitter()
        split.addWidget(self.names)
        split.addWidget(middle)
        split.setSizes([180, 800])
        QVBoxLayout(self).addWidget(split)

        self.table.itemChanged.connect(self._refresh)
        self.name.textChanged.connect(self._refresh)
        self.packed.toggled.connect(self._refresh)
        self.kind.currentTextChanged.connect(lambda _: self._set_rows([]))

    def set_session(self, session):
        self.session = session
        self.new()
        self._reload_names()

    def _reload_names(self):
        self.names.blockSignals(True)
        self.names.clear()
        if self.session:
            self.names.addItems(sorted(self.session.db.structs()))
        self.names.blockSignals(False)

    def _set_rows(self, fields):
        self._loading = True
        enum = self.kind.currentText() == "enum"
        headers = ["Member", "Value"] if enum else ["Field", "Type", "Count", "Offset", "Size / padding"]
        self.table.setColumnCount(len(headers))
        self.table.setHorizontalHeaderLabels(headers)
        self.table.setRowCount(0)
        for f in fields:
            values = [f["name"], f["value"]] if enum else [f["name"], f["type"], f.get("count", 1)]
            row = self.table.rowCount()
            self.table.insertRow(row)
            for c, value in enumerate(values):
                self.table.setItem(row, c, QTableWidgetItem(str(value)))
        self._loading = False
        self._refresh()

    def _load(self, name):
        if not name or not self.session:
            return
        d = self.session.db.structs().get(name)
        if d:
            self._loading = True
            self.name.setText(name)
            self.kind.setCurrentText(d.get("kind", "struct"))
            self.packed.setChecked(d.get("packed", False))
            self._set_rows(d["fields"])

    def _cell(self, row, col, default=""):
        item = self.table.item(row, col)
        return item.text().strip() if item and item.text().strip() else default

    def definition(self):
        enum = self.kind.currentText() == "enum"
        fields = []
        for r in range(self.table.rowCount()):
            if enum:
                fields.append({"name": self._cell(r, 0), "value": int(self._cell(r, 1, "0"), 0)})
            else:
                fields.append({"name": self._cell(r, 0), "type": self._cell(r, 1, "uint32_t"),
                               "count": int(self._cell(r, 2, "1"), 0)})
        return {"kind": self.kind.currentText(), "packed": self.packed.isChecked(), "fields": fields}

    def _refresh(self, *_):
        if self._loading:
            return
        pointer = self.session.binary.bits // 8 if self.session else 8
        known = self.session.db.structs() if self.session else {}
        try:
            d = self.definition()
            text = structs.render(self.name.text() or "unnamed", d, pointer, known)
            if d["kind"] == "struct":
                laid, total, align = structs.layout(d["fields"], pointer, known, d["packed"])
                self._loading = True
                for r, f in enumerate(laid):
                    for c, value in ((3, f"0x{f['offset']:02x}"),
                                     (4, f"{f['size']}" + (f"  (+{f['padding']} pad before)" if f["padding"] else ""))):
                        item = QTableWidgetItem(value)
                        item.setFlags(Qt.ItemFlag.ItemIsEnabled)
                        self.table.setItem(r, c, item)
                self._loading = False
                self.message.setText(f"size 0x{total:x} ({total} bytes), alignment {align}")
            else:
                self.message.setText(f"{len(d['fields'])} members")
            self.preview.setPlainText(text)
        except (ValueError, KeyError) as exc:
            self._loading = False
            self.message.setText(str(exc))

    def new(self):
        self.name.clear()
        self.names.clearSelection()
        self._set_rows([])

    def add_field(self):
        row = self.table.rowCount()
        self._loading = True
        self.table.insertRow(row)
        enum = self.kind.currentText() == "enum"
        for c, value in enumerate([f"MEMBER_{row}", str(row)] if enum else [f"field_{row}", "uint32_t", "1"]):
            self.table.setItem(row, c, QTableWidgetItem(value))
        self._loading = False
        self._refresh()

    def remove_field(self):
        if self.table.currentRow() >= 0:
            self.table.removeRow(self.table.currentRow())
            self._refresh()

    def save(self):
        if not self.session:
            self.message.setText("open a binary first")
            return
        try:
            name = structs.check_ident(self.name.text())
            d = self.definition()
            structs.render(name, d, self.session.binary.bits // 8, self.session.db.structs())
        except (ValueError, KeyError) as exc:
            self.message.setText(str(exc))
            return
        self.session.db.save_struct(name, d)
        self._reload_names()
        self.changed.emit()

    def delete(self):
        if self.session and self.names.currentItem():
            self.session.db.delete_struct(self.names.currentItem().text())
            self._reload_names()
            self.new()
            self.changed.emit()
