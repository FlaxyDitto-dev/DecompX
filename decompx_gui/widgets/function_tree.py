"""Searchable sidebar: functions, imports, exports, strings, structs and sections."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QLineEdit, QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from decompx_core import analyzer

ADDR = Qt.ItemDataRole.UserRole


class FunctionTree(QWidget):
    function_selected = Signal(object)
    address_selected = Signal(object)
    offset_selected = Signal(object)
    edit_text_requested = Signal(object)  # file offset of a string

    TABS = {"Functions": ["Name", "Address"], "Imports": ["Name", "Library"], "Exports": ["Name", "Address"],
            "Strings": ["String", "Address"], "Structs": ["Name", "Kind"], "Sections": ["Name", "Address"]}

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.search = QLineEdit(placeholderText="Filter…")
        self.search.textChanged.connect(self._filter)
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.trees = {}
        for name, headers in self.TABS.items():
            tree = QTreeWidget()
            tree.setHeaderLabels(headers)
            tree.setRootIsDecorated(False)
            tree.setUniformRowHeights(True)
            tree.setColumnWidth(0, 180)
            tree.itemActivated.connect(self._activated)
            tree.itemClicked.connect(self._activated)
            if name == "Strings":
                tree.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)
                action = QAction("Edit text…", tree)
                action.triggered.connect(lambda: self._edit_string())
                tree.addAction(action)
                tree.setToolTip("Right-click a string to edit it")
            self.trees[name] = tree
            self.tabs.addTab(tree, name)
        self.tabs.currentChanged.connect(lambda _: self._filter(self.search.text()))
        layout.addWidget(self.search)
        layout.addWidget(self.tabs)

    def _fill(self, tab, rows):
        tree = self.trees[tab]
        tree.clear()
        items = []
        for first, second, payload in rows:
            item = QTreeWidgetItem([first, second])
            item.setData(0, ADDR, payload)
            items.append(item)
        tree.addTopLevelItems(items)

    def populate(self, session, strings=None):
        b = session.binary
        self._fill("Functions", [(f.name, f"0x{a:x}", ("func", a)) for a, f in session.functions.items()])
        self._fill("Imports", [(s.name, s.library, ("addr", s.address)) for s in b.imports])
        self._fill("Exports", [(s.name, f"0x{s.address:x}", ("func", s.address)) for s in b.exports])
        if strings is None:
            strings = analyzer.extract_strings(b, limit=20000)
        self._fill("Strings", [(s.value[:200], f"0x{s.address:x}" if s.address is not None else f"+0x{s.offset:x}",
                                ("off", s.offset)) for s in strings[:20000]])
        self._fill("Sections", [(s.name, f"0x{s.vaddr:x} {s.perms}", ("off", s.offset)) for s in b.sections])
        self.refresh_structs(session)
        self._filter(self.search.text())

    def refresh_structs(self, session):
        self._fill("Structs", [(n, d.get("kind", "struct"), ("struct", n)) for n, d in session.db.structs().items()])

    def _filter(self, text):
        tree = self.tabs.currentWidget()
        needle = text.lower()
        for i in range(tree.topLevelItemCount()):
            item = tree.topLevelItem(i)
            item.setHidden(needle not in (item.text(0) + " " + item.text(1)).lower())

    def _edit_string(self):
        item = self.trees["Strings"].currentItem()
        if item:
            self.edit_text_requested.emit(item.data(0, ADDR)[1])

    def _activated(self, item, _column):
        kind, value = item.data(0, ADDR)
        if kind == "func":
            self.function_selected.emit(value)
        elif kind == "addr":
            self.address_selected.emit(value)
        elif kind == "off":
            self.offset_selected.emit(value)
