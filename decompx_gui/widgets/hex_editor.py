"""Virtualised, editable hex + ASCII view with patch highlighting and a Keystone assembler dialog."""
from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QKeySequence, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QDialog, QDialogButtonBox, QFileDialog, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton,
                               QTableView, QVBoxLayout, QWidget)

from decompx_core.patcher import PatchError, assemble

from .. import theme

COLS = 16


class HexModel(QAbstractTableModel):
    patched = Signal()

    def __init__(self):
        super().__init__()
        self.session = None
        self.modified = set()

    def set_session(self, session):
        self.beginResetModel()
        self.session = session
        self.modified = session.patcher.modified_offsets() if session else set()
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        if parent.isValid() or not self.session:
            return 0
        return (len(self.session.binary.data) + COLS - 1) // COLS

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else COLS + 1

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole or not self.session:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return f"{section:02X}" if section < COLS else "ASCII"
        offset = section * COLS
        va = self.session.binary.offset_to_va(offset)
        return f"{offset:08x}" + (f" | {va:x}" if va is not None else "")

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        data = self.session.binary.data
        row, col = index.row(), index.column()
        if col == COLS:
            if role == Qt.ItemDataRole.DisplayRole:
                return "".join(chr(b) if 32 <= b < 127 else "." for b in data[row * COLS:(row + 1) * COLS])
            return None
        off = row * COLS + col
        if off >= len(data):
            return None
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.EditRole):
            return f"{data[off]:02x}"
        if role == Qt.ItemDataRole.ForegroundRole:
            if off in self.modified:
                return QColor(theme.CYAN)
            return QColor(theme.DIM) if data[off] == 0 else None
        if role == Qt.ItemDataRole.BackgroundRole and off in self.modified:
            return QColor(0, 240, 255, 45)
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return Qt.AlignmentFlag.AlignCenter
        return None

    def flags(self, index):
        base = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
        if index.column() < COLS and index.row() * COLS + index.column() < len(self.session.binary.data):
            base |= Qt.ItemFlag.ItemIsEditable
        return base

    def setData(self, index, value, role=Qt.ItemDataRole.EditRole):
        try:
            byte = int(str(value).strip(), 16)
        except ValueError:
            return False
        off = index.row() * COLS + index.column()
        if not 0 <= byte <= 255 or byte == self.session.binary.data[off]:
            return False
        self.session.patcher.patch_offset(off, bytes([byte]), "hex edit")
        self.refresh()
        self.patched.emit()
        return True

    def refresh(self):
        self.modified = self.session.patcher.modified_offsets()
        if self.rowCount():
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, COLS))


class AssemblerDialog(QDialog):
    def __init__(self, session, address, parent=None):
        super().__init__(parent)
        self.session = session
        self.setWindowTitle("Inline assembler")
        self.resize(520, 300)
        layout = QVBoxLayout(self)
        self.address = QLineEdit(f"0x{address:x}")
        self.source = QPlainTextEdit(placeholderText="e.g.  mov eax, 1\n      ret")
        self.source.setFont(theme.mono())
        self.preview = QLabel("")
        self.preview.setFont(theme.mono(9))
        self.preview.setWordWrap(True)
        self.overflow = QCheckBox("Allow overwriting following instructions")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Apply | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Apply).clicked.connect(self._apply)
        buttons.rejected.connect(self.reject)
        for w in (QLabel("Virtual address"), self.address, self.source, self.preview, self.overflow, buttons):
            layout.addWidget(w)
        self.source.textChanged.connect(self._preview)

    def _preview(self):
        try:
            b = self.session.binary
            code = assemble(self.source.toPlainText(), b.arch, int(self.address.text(), 0), b.endian)
            self.preview.setText(f"{len(code)} bytes: {code.hex(' ')}")
        except (PatchError, ValueError) as exc:
            self.preview.setText(str(exc))

    def _apply(self):
        try:
            self.session.patcher.asm(int(self.address.text(), 0), self.source.toPlainText(),
                                     allow_overflow=self.overflow.isChecked())
        except (PatchError, ValueError) as exc:
            QMessageBox.warning(self, "Assembler", str(exc))
            return
        self.accept()


class HexEditor(QWidget):
    patched = Signal()

    def __init__(self):
        super().__init__()
        self.session = None
        self.model = HexModel()
        self.model.patched.connect(self.patched)
        self.view = QTableView()
        self.view.setModel(self.model)
        self.view.setFont(theme.mono())
        self.view.setShowGrid(False)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.ContiguousSelection)
        self.view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.view.horizontalHeader().setDefaultSectionSize(32)
        self.view.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.view.verticalHeader().setDefaultSectionSize(22)
        bar = QHBoxLayout()
        self.goto_edit = QLineEdit(placeholderText="Go to address (0x…) or file offset (+0x…)")
        self.goto_edit.returnPressed.connect(self._goto_text)
        bar.addWidget(self.goto_edit, 1)
        for label, slot in (("Assemble…", self.open_assembler), ("NOP selection", self.nop_selection),
                            ("Undo", self.undo), ("Redo", self.redo), ("Save patched copy…", self.save_as)):
            button = QPushButton(label)
            button.clicked.connect(slot)
            bar.addWidget(button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(bar)
        layout.addWidget(self.view)
        for keys, slot in ((QKeySequence.StandardKey.Undo, self.undo), (QKeySequence.StandardKey.Redo, self.redo)):
            sc = QShortcut(QKeySequence(keys), self, slot)
            sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)

    def set_session(self, session):
        self.session = session
        self.model.set_session(session)
        self.view.setColumnWidth(COLS, 160)
        self.view.verticalHeader().setFixedWidth(170)

    def goto_offset(self, offset):
        if self.session and 0 <= offset < len(self.session.binary.data):
            index = self.model.index(offset // COLS, offset % COLS)
            self.view.setCurrentIndex(index)
            self.view.scrollTo(index, QAbstractItemView.ScrollHint.PositionAtCenter)

    def goto_address(self, address):
        if self.session:
            off = self.session.binary.va_to_offset(address)
            if off is not None:
                self.goto_offset(off)

    def _goto_text(self):
        text = self.goto_edit.text().strip()
        try:
            if text.startswith("+"):
                self.goto_offset(int(text[1:], 0))
            else:
                self.goto_address(int(text, 0))
        except ValueError:
            self.goto_edit.selectAll()

    def _selected_offsets(self):
        size = len(self.session.binary.data) if self.session else 0
        return sorted(i.row() * COLS + i.column() for i in self.view.selectionModel().selectedIndexes()
                      if i.column() < COLS and i.row() * COLS + i.column() < size) if size else []

    def _changed(self):
        self.model.refresh()
        self.patched.emit()

    def open_assembler(self):
        if not self.session:
            return
        offsets = self._selected_offsets()
        address = self.session.binary.offset_to_va(offsets[0]) if offsets else None
        if AssemblerDialog(self.session, address if address is not None else self.session.binary.entry, self).exec():
            self._changed()

    def nop_selection(self):
        offsets = self._selected_offsets()
        if not offsets:
            return
        address = self.session.binary.offset_to_va(offsets[0])
        try:
            if address is None:
                raise PatchError("selection is not mapped code")
            self.session.patcher.nop(address, offsets[-1] - offsets[0] + 1)
        except PatchError as exc:
            QMessageBox.warning(self, "NOP", str(exc))
            return
        self._changed()

    def undo(self):
        if self.session and self.session.patcher.undo():
            self._changed()

    def redo(self):
        if self.session and self.session.patcher.redo():
            self._changed()

    def save_as(self):
        if not self.session:
            return
        p = self.session.binary.path
        out, _ = QFileDialog.getSaveFileName(self, "Save patched copy", str(p.with_name(p.stem + "_patched" + p.suffix)))
        if out:
            try:
                self.session.patcher.save(out)
            except (PatchError, OSError) as exc:
                QMessageBox.warning(self, "Save", str(exc))
