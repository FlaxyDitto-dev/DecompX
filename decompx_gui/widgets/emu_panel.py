"""Unicorn register/stack inspector, memory watch and stepping controls."""
from PySide6.QtCore import Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton, QSplitter, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from decompx_core.emulator import SCRATCH, EmulationError, Emulator

from .. import theme, workers


def _table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setFont(theme.mono(9))
    t.verticalHeader().hide()
    t.horizontalHeader().setStretchLastSection(True)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    return t


class EmuPanel(QWidget):
    pc_changed = Signal(object)

    def __init__(self):
        super().__init__()
        self.session = self.func = self.emu = None
        self.previous = {}
        self.busy = False
        self.args = QLineEdit(placeholderText=f"Arguments, e.g. 5, 0x10 (scratch buffer at 0x{SCRATCH:x})")
        self.watch = QLineEdit(placeholderText="Watch address(es), e.g. 0xbee0000, 0x140003000")
        self.watch.returnPressed.connect(self._refresh)
        bar = QHBoxLayout()
        bar.addWidget(self.args, 1)
        self.buttons = []
        for label, slot in (("Reset", self.reset), ("Step", self.step), ("Run", self.run)):
            b = QPushButton(label)
            b.clicked.connect(slot)
            self.buttons.append(b)
            bar.addWidget(b)
        self.status = QLabel("Select a function, enter arguments and press Reset.")
        self.status.setWordWrap(True)
        self.regs = _table(["Register", "Value"])
        self.stack = _table(["Stack address", "Value"])
        self.log = QPlainTextEdit(readOnly=True)
        self.memory = QPlainTextEdit(readOnly=True)
        self.log.setFont(theme.mono(9))
        self.memory.setFont(theme.mono(9))
        top = QSplitter()
        top.addWidget(self.regs)
        top.addWidget(self.stack)
        bottom = QSplitter()
        bottom.addWidget(self.log)
        bottom.addWidget(self.memory)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(bar)
        layout.addWidget(self.status)
        layout.addWidget(top, 2)
        layout.addWidget(self.watch)
        layout.addWidget(bottom, 1)

    def set_function(self, session, func):
        self.session, self.func, self.emu = session, func, None
        self.status.setText(f"Ready: {func.name}. Press Reset." if func else "")
        self.log.clear()
        self.memory.clear()
        self.regs.setRowCount(0)
        self.stack.setRowCount(0)

    def reset(self):
        if not self.func:
            return
        try:
            args = [int(a.strip(), 0) for a in self.args.text().split(",") if a.strip()]
            self.emu = Emulator(self.session.binary)
            self.emu.setup_call(self.func.address, args)
        except (ValueError, EmulationError) as exc:
            self.status.setText(str(exc))
            return
        self.previous = {}
        self.log.clear()
        self.status.setText(f"Stopped at entry 0x{self.func.address:x}")
        self._refresh()

    def step(self):
        if self.busy:
            return
        if not self.emu:
            self.reset()
        if not self.emu or self.emu.finished:
            return
        pc = self.emu.pc
        try:
            text = self.emu.step()
        except EmulationError as exc:
            self.status.setText(str(exc))
        else:
            self.log.appendPlainText(f"{pc:08x}  {text}")
            self._report()
        self._refresh()

    def run(self):
        if self.busy:
            return
        if not self.emu or self.emu.finished:
            self.reset()
        if not self.emu:
            return
        emu = self.emu
        self.busy = True
        for b in self.buttons:
            b.setEnabled(False)
        self.status.setText("running…")

        def done():
            self.busy = False
            for b in self.buttons:
                b.setEnabled(True)
            if self.emu is emu:
                self._refresh()

        workers.start(lambda w: emu.run(), lambda _: self.emu is emu and self._report(),
                      lambda m: self.emu is emu and self.status.setText(m), done=done)

    def _report(self):
        if self.emu.finished:
            value = self.emu.reg(self.emu.info.ret)
            self.status.setText(f"Returned {value:#x} ({value}) · {len(self.emu.writes)} memory writes")
        else:
            self.status.setText(f"Stopped at 0x{self.emu.pc:x}")

    def _fill(self, table, rows, changed=()):
        table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                item = QTableWidgetItem(value)
                if r in changed:
                    item.setForeground(QColor(theme.CYAN))
                table.setItem(r, c, item)

    def _refresh(self):
        if not self.emu:
            return
        width = self.emu.binary.bits // 4
        regs = self.emu.registers()
        changed = {i for i, (n, v) in enumerate(regs.items()) if self.previous and self.previous.get(n) != v}
        self._fill(self.regs, [(n, f"{v:0{width}x}") for n, v in regs.items()], changed)
        self.previous = regs
        self._fill(self.stack, [(f"{a:x}", f"{v:0{width}x}") for a, v in self.emu.stack(24)])
        dump = []
        for token in self.watch.text().split(","):
            if not token.strip():
                continue
            try:
                address = int(token.strip(), 0)
                data = self.emu.read(address, 64)
                for i in range(0, 64, 16):
                    row = data[i:i + 16]
                    dump.append(f"{address + i:08x}  {row.hex(' ')}  "
                                + "".join(chr(b) if 32 <= b < 127 else "." for b in row))
            except (ValueError, EmulationError, OverflowError) as exc:
                dump.append(str(exc))
        self.memory.setPlainText("\n".join(dump))
        if not self.emu.finished:
            self.pc_changed.emit(self.emu.pc)
