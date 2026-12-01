"""Dark theme with cyan accents."""
from PySide6.QtGui import QColor, QFont, QFontDatabase, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtCore import QRegularExpression

BG, PANEL, BORDER, TEXT, DIM, CYAN = "#0d1117", "#161b22", "#30363d", "#c9d1d9", "#8b949e", "#00f0ff"
GREEN, RED, YELLOW, PURPLE = "#3fb950", "#f85149", "#d29922", "#bc8cff"

QSS = f"""
QWidget {{ background: {BG}; color: {TEXT}; font-size: 13px; }}
QMainWindow::separator {{ background: {BORDER}; width: 2px; height: 2px; }}
QDockWidget::title {{ background: rgba(22,27,34,210); padding: 6px; border-bottom: 1px solid rgba(0,240,255,60); }}
QTreeWidget, QTableView, QTableWidget, QPlainTextEdit, QTextEdit, QListWidget, QGraphicsView {{
    background: {PANEL}; border: 1px solid rgba(0,240,255,35); border-radius: 6px;
    selection-background-color: rgba(0,240,255,70); selection-color: #ffffff; }}
QHeaderView::section {{ background: {BG}; color: {DIM}; border: none; border-bottom: 1px solid {BORDER}; padding: 4px; }}
QLineEdit, QComboBox, QSpinBox {{ background: rgba(22,27,34,220); border: 1px solid {BORDER}; border-radius: 6px; padding: 5px; }}
QLineEdit:focus, QComboBox:focus {{ border: 1px solid {CYAN}; }}
QPushButton {{ background: rgba(0,240,255,18); border: 1px solid rgba(0,240,255,90); border-radius: 6px; padding: 5px 12px; }}
QPushButton:hover {{ background: rgba(0,240,255,50); }}
QPushButton:disabled {{ color: {DIM}; border-color: {BORDER}; background: transparent; }}
QTabBar::tab {{ background: {BG}; color: {DIM}; padding: 7px 14px; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {CYAN}; border-bottom: 2px solid {CYAN}; }}
QTabWidget::pane {{ border: none; }}
QMenuBar::item:selected, QMenu::item:selected {{ background: rgba(0,240,255,50); }}
QMenu {{ background: {PANEL}; border: 1px solid {BORDER}; }}
QStatusBar {{ color: {DIM}; }}
QDialog {{ background: rgba(22,27,34,245); }}
QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; }}
QScrollBar::handle {{ background: {BORDER}; border-radius: 5px; min-height: 24px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
"""


def mono(size: int = 10) -> QFont:
    families = QFontDatabase.families()
    for name in ("JetBrains Mono", "Cascadia Mono", "Consolas", "DejaVu Sans Mono"):
        if name in families:
            return QFont(name, size)
    f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    f.setPointSize(size)
    return f


class Highlighter(QSyntaxHighlighter):
    CPP = [
        (r"\b(auto|bool|break|case|char|class|const|constexpr|continue|default|do|else|enum|for|goto|if|int|long|"
         r"namespace|return|short|signed|sizeof|static|static_cast|struct|switch|typedef|unsigned|void|while)\b", PURPLE),
        (r"\b(u?int(8|16|32|64)_t|size_t|std)\b", CYAN),
        (r"\b(0x[0-9a-fA-F]+|\d+)[uUlL]*\b", YELLOW),
        (r"\"[^\"]*\"|'[^']*'", GREEN),
        (r"^\s*#.*", PURPLE),
        (r"//.*", DIM),
    ]
    ASM = [
        (r"^[0-9a-f]+", DIM),
        (r"\b(call|ret|j[a-z]+|b\.?[a-z]{0,2}|bl|jal|jr)\b", CYAN),
        (r"\b([re]?[abcd]x|[re]?[sd]i|[re]?[sb]p|r\d+[dwb]?|x\d+|w\d+|\$\w+)\b", PURPLE),
        (r"\b0x[0-9a-f]+\b", YELLOW),
        (r";.*$", GREEN),
        (r"^loc_\w+:", CYAN),
    ]

    def __init__(self, document, mode: str = "cpp"):
        super().__init__(document)
        self.rules = []
        for pattern, color in (self.CPP if mode == "cpp" else self.ASM):
            fmt = QTextCharFormat()
            fmt.setForeground(QColor(color))
            self.rules.append((QRegularExpression(pattern), fmt))

    def highlightBlock(self, text):
        for rx, fmt in self.rules:
            it = rx.globalMatch(text)
            while it.hasNext():
                m = it.next()
                self.setFormat(m.capturedStart(), m.capturedLength(), fmt)
