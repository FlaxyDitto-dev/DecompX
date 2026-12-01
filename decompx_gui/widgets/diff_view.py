"""Side-by-side assembly and lifted C++ comparison of two binary versions."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSplitter,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from decompx_core import diff_engine
from decompx_core.session import Session

from .. import theme, workers

BACKGROUND = {"replace": QColor(210, 153, 34, 55), "delete": QColor(248, 81, 73, 55),
              "insert": QColor(63, 185, 80, 55)}


class DiffView(QWidget):
    def __init__(self):
        super().__init__()
        self.session = self.other = None
        self.matches = []
        self.open_button = QPushButton("Compare with binary…")
        self.open_button.clicked.connect(self.choose)
        self.mode = QComboBox()
        self.mode.addItems(["Assembly", "Lifted C++"])
        self.mode.currentIndexChanged.connect(lambda _: self._show())
        self.status = QLabel("Open a binary, then choose a second version to compare.")
        bar = QHBoxLayout()
        bar.addWidget(self.open_button)
        bar.addWidget(self.mode)
        bar.addWidget(self.status, 1)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Status", "Sim.", "Old", "New"])
        self.tree.setRootIsDecorated(False)
        self.tree.currentItemChanged.connect(lambda *_: self._show())
        self.left, self.right = QPlainTextEdit(readOnly=True), QPlainTextEdit(readOnly=True)
        for edit in (self.left, self.right):
            edit.setFont(theme.mono())
            edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        for a, b in ((self.left, self.right), (self.right, self.left)):
            a.verticalScrollBar().valueChanged.connect(b.verticalScrollBar().setValue)
        sides = QSplitter()
        sides.addWidget(self.left)
        sides.addWidget(self.right)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.tree)
        split.addWidget(sides)
        split.setSizes([200, 500])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(bar)
        layout.addWidget(split)

    def set_session(self, session):
        self.session, self.other, self.matches = session, None, []
        self.tree.clear()
        self.left.clear()
        self.right.clear()
        self.status.setText("Choose a second version to compare.")

    def choose(self):
        if not self.session:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Second version", str(self.session.binary.path.parent))
        if path:
            self.compare(path)

    def compare(self, path):
        base = self.session

        def job(w):
            other = Session(path)
            return other, diff_engine.diff_functions(base.functions, other.functions), diff_engine.diff_bytes(
                base.binary.data, other.binary.data)

        def result(value):
            if self.session is not base:
                return
            self.other, self.matches, runs = value
            self.tree.clear()
            colors = {"modified": theme.YELLOW, "added": theme.GREEN, "removed": theme.RED, "identical": theme.DIM}
            for n, m in enumerate(self.matches):
                item = QTreeWidgetItem([m.status, f"{m.similarity:.0%}" if m.old and m.new else "-",
                                        m.old.name if m.old else "-", m.new.name if m.new else "-"])
                item.setForeground(0, QColor(colors[m.status]))
                item.setData(0, Qt.ItemDataRole.UserRole, n)
                self.tree.addTopLevelItem(item)
            changed = sum(m.status != "identical" for m in self.matches)
            self.status.setText(f"{changed} changed of {len(self.matches)} functions · {len(runs)} byte ranges differ")

        self.status.setText("analysing…")
        self.open_button.setEnabled(False)
        workers.start(job, result, self.status.setText, done=lambda: self.open_button.setEnabled(True))

    def _show(self):
        item = self.tree.currentItem()
        if not item:
            return
        m = self.matches[item.data(0, Qt.ItemDataRole.UserRole)]
        if self.mode.currentIndex() == 0:
            a = diff_engine.normalize(m.old) if m.old else []
            b = diff_engine.normalize(m.new) if m.new else []
        else:
            # Lifted code for the second binary comes from a project file beside it, if present.
            a = self.session.db.lifted().get(m.old.address, "").splitlines() if m.old else []
            b = []
            if m.new:
                from decompx_core.project_db import ProjectDB
                project = self.other.binary.path.with_suffix(".dcx")
                if project.exists():
                    db = ProjectDB(project)
                    b = db.lifted().get(m.new.address, "").splitlines()
                    db.close()
        rows = diff_engine.side_by_side(a, b)
        self._fill(self.left, [(t, x) for t, x, _ in rows])
        self._fill(self.right, [(t, y) for t, _, y in rows])

    def _fill(self, edit, rows):
        edit.clear()
        cursor = edit.textCursor()
        for n, (tag, text) in enumerate(rows):
            fmt = QTextCharFormat()
            if tag in BACKGROUND:
                fmt.setBackground(BACKGROUND[tag])
            if n:
                cursor.insertBlock()
            cursor.insertText(text or " ", fmt)
        edit.moveCursor(QTextCursor.MoveOperation.Start)
