"""Linear disassembly synchronised with an interactive control-flow graph."""
from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPainter, QPainterPath, QPen, QPolygonF, QTextCursor, QTextFormat
from PySide6.QtWidgets import (QGraphicsRectItem, QGraphicsScene, QGraphicsSimpleTextItem, QGraphicsView,
                               QInputDialog, QPlainTextEdit, QSplitter, QTextEdit, QVBoxLayout, QWidget)

from .. import theme

MAX_GRAPH_BLOCKS = 400


def layout_blocks(func):
    """Layered layout: longest path from the entry, ignoring back edges."""
    back = set(func.back_edges())
    order, seen = [], set()
    stack = [(func.address, False)]
    while stack:
        node, processed = stack.pop()
        if processed:
            order.append(node)
            continue
        if node in seen or node not in func.blocks:
            continue
        seen.add(node)
        stack.append((node, True))
        stack.extend((t, False) for t, _ in func.blocks[node].succs if (node, t) not in back)
    order.reverse()
    order += [a for a in sorted(func.blocks) if a not in seen]
    rank = {a: 0 for a in order}
    position = {a: i for i, a in enumerate(order)}
    for a in order:
        for t, _ in func.blocks[a].succs:
            if (a, t) not in back and position[t] > position[a]:
                rank[t] = max(rank[t], rank[a] + 1)
    layers = {}
    for a in order:
        layers.setdefault(rank[a], []).append(a)
    return layers


class BlockItem(QGraphicsRectItem):
    def __init__(self, address, text, view):
        super().__init__()
        self.address, self.view = address, view
        label = QGraphicsSimpleTextItem(text, self)
        label.setFont(theme.mono(9))
        label.setBrush(QColor(theme.TEXT))
        label.setPos(8, 6)
        r = label.boundingRect()
        self.setRect(0, 0, r.width() + 16, r.height() + 12)
        self.setBrush(QBrush(QColor(22, 27, 34, 235)))
        self.mark(False)

    def mark(self, selected):
        self.setPen(QPen(QColor(theme.CYAN if selected else theme.BORDER), 2 if selected else 1))

    def mousePressEvent(self, event):
        self.view.block_clicked.emit(self.address)
        super().mousePressEvent(event)


class GraphView(QGraphicsView):
    block_clicked = Signal(object)

    def __init__(self):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.items_by_address = {}

    def wheelEvent(self, event):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        if 0.05 < self.transform().m11() * factor < 4:
            self.scale(factor, factor)

    def show_function(self, func):
        scene = self.scene()
        scene.clear()
        self.items_by_address = {}
        self.resetTransform()
        if len(func.blocks) > MAX_GRAPH_BLOCKS:
            scene.addSimpleText(f"{len(func.blocks)} blocks: too large to graph").setBrush(QColor(theme.DIM))
            return
        for a, b in func.blocks.items():
            lines = [f"{i.address:x}  {i.mnemonic:<7} {i.op_str}" for i in b.insns[:30]]
            if len(b.insns) > 30:
                lines.append(f"… {len(b.insns) - 30} more")
            item = BlockItem(a, "\n".join(lines), self)
            scene.addItem(item)
            self.items_by_address[a] = item
        y = 0.0
        for _, nodes in sorted(layout_blocks(func).items()):
            items = [self.items_by_address[a] for a in nodes]
            width = sum(i.rect().width() for i in items) + 50 * (len(items) - 1)
            x = -width / 2
            for item in items:
                item.setPos(x, y)
                x += item.rect().width() + 50
            y += max(i.rect().height() for i in items) + 60
        colors = {"true": theme.GREEN, "false": theme.RED, "jump": theme.CYAN, "fall": theme.DIM}
        far = scene.itemsBoundingRect().right()
        back_count = 0
        for a, b in func.blocks.items():
            for target, kind in b.succs:
                s, t = self.items_by_address[a], self.items_by_address[target]
                start = QPointF(s.x() + s.rect().width() / 2 + (-12 if kind == "false" else 12 if kind == "true" else 0),
                                s.y() + s.rect().height())
                end = QPointF(t.x() + t.rect().width() / 2, t.y())
                path = QPainterPath(start)
                if end.y() > start.y():
                    mid = (start.y() + end.y()) / 2
                    path.cubicTo(QPointF(start.x(), mid), QPointF(end.x(), mid), end)
                else:  # loop edge: route around the right-hand side
                    back_count += 1
                    side = far + 30 + 12 * back_count
                    path.cubicTo(QPointF(side, start.y() + 60), QPointF(side, end.y() - 60), end)
                edge = scene.addPath(path, QPen(QColor(colors[kind]), 1.5))
                edge.setZValue(-1)
                head = QPolygonF([end, end + QPointF(-5, -9), end + QPointF(5, -9)])
                scene.addPolygon(head, QPen(Qt.PenStyle.NoPen), QBrush(QColor(colors[kind])))
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-80, -80, 80, 80))
        entry = self.items_by_address.get(func.address)
        if entry:
            self.centerOn(entry)

    def highlight(self, address):
        for a, item in self.items_by_address.items():
            item.mark(a == address)
        if address in self.items_by_address:
            self.ensureVisible(self.items_by_address[address])


class DisasmView(QWidget):
    address_changed = Signal(object)
    comment_requested = Signal(object, str)

    def __init__(self):
        super().__init__()
        self.func = None
        self.line_addresses = []
        self.comments = {}
        self.listing = QPlainTextEdit(readOnly=True)
        self.listing.setFont(theme.mono())
        self.listing.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.listing.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                             | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.highlighter = theme.Highlighter(self.listing.document(), "asm")
        self.listing.cursorPositionChanged.connect(self._cursor_moved)
        self.graph = GraphView()
        self.graph.block_clicked.connect(self.goto)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self.listing)
        split.addWidget(self.graph)
        split.setSizes([500, 600])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(split)
        self.listing.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)
        from PySide6.QtGui import QAction, QKeySequence
        act = QAction("Add / edit comment (;)", self.listing)
        act.setShortcut(QKeySequence(";"))
        act.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        act.triggered.connect(self._edit_comment)
        self.listing.addAction(act)

    def show_function(self, func, session):
        self.func = func
        self.comments = session.db.comments()
        names = session.names()
        imports = {s.address: s.name for s in session.binary.imports}
        lines, addresses = [], []
        for i in func.instructions:
            if i.address in func.blocks:
                lines.append(f"loc_{i.address:x}:")
                addresses.append(i.address)
            notes = [names[i.target]] if i.target in names else []
            notes += [imports[r] for r in i.refs if r in imports]
            if i.address in self.comments:
                notes.append(self.comments[i.address].replace("\n", " "))
            lines.append(f"{i.address:08x}  {i.mnemonic:<8} {i.op_str}" + (f"  ; {', '.join(notes)}" if notes else ""))
            addresses.append(i.address)
        self.line_addresses = addresses
        self.listing.blockSignals(True)
        self.listing.setPlainText("\n".join(lines))
        self.listing.blockSignals(False)
        self.graph.show_function(func)
        self.goto(func.address)

    def current_address(self):
        n = self.listing.textCursor().blockNumber()
        return self.line_addresses[n] if n < len(self.line_addresses) else None

    def goto(self, address):
        if address in self.line_addresses:
            block = self.listing.document().findBlockByNumber(self.line_addresses.index(address))
            self.listing.setTextCursor(QTextCursor(block))
            self.listing.centerCursor()
            self._cursor_moved()

    def _cursor_moved(self):
        address = self.current_address()
        if address is None or self.func is None:
            return
        sel = QTextEdit.ExtraSelection()
        sel.format.setBackground(QColor(0, 240, 255, 35))
        sel.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
        sel.cursor = self.listing.textCursor()
        sel.cursor.clearSelection()
        self.listing.setExtraSelections([sel])
        for start, block in self.func.blocks.items():
            if block.start <= address < block.end:
                self.graph.highlight(start)
                break
        self.address_changed.emit(address)

    def _edit_comment(self):
        address = self.current_address()
        if address is None:
            return
        text, ok = QInputDialog.getText(self, "Comment", f"Comment at 0x{address:x}:",
                                        text=self.comments.get(address, ""))
        if ok:
            self.comment_requested.emit(address, text)

    def current_block_text(self):
        address = self.current_address()
        if self.func is None or address is None:
            return ""
        for b in self.func.blocks.values():
            if b.start <= address < b.end:
                return "\n".join(f"{i.address:x}: {i.text}" for i in b.insns)
        return ""
