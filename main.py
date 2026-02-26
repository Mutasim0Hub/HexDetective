from PyQt5 import QtWidgets, QtGui, QtCore
import sys
import binascii
import os
import hashlib
from datetime import datetime
from signatures import SIGNATURES

MAX_DISPLAY_SIZE = 5 * 1024 * 1024
MAX_SCAN_SIZE = 10 * 1024 * 1024


def bytes_to_hex(b: bytes) -> str:
    return binascii.hexlify(b).upper().decode('ascii')


def format_hex_lines(data: bytes, bytes_per_line=16):
    lines = []
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        hex_bytes = ' '.join(f"{x:02X}" for x in chunk)
        ascii_repr = ''.join(chr(x) if 32 <= x < 127 else '.' for x in chunk)
        lines.append((i, hex_bytes, ascii_repr))
    return lines


def detect_file_type(data: bytes):
    file_start = bytes_to_hex(data[:32])
    for name, info in SIGNATURES.items():
        for header in info['headers']:
            if file_start.startswith(header):
                return name
    return "Unknown"


def calculate_hashes(file_path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest().upper(), sha1.hexdigest().upper(), sha256.hexdigest().upper()


def deep_scan(data: bytes):
    findings = []
    hex_data = bytes_to_hex(data)
    for name, info in SIGNATURES.items():
        for header in info['headers']:
            pos = hex_data.find(header)
            if pos != -1:
                findings.append((name, pos // 2))
    return findings


class FileTab(QtWidgets.QWidget):
    def __init__(self, file_path):
        super().__init__()
        self.file_path = file_path
        self.full_size = os.path.getsize(file_path)
        with open(file_path, 'rb') as f:
            self.display_data = f.read(MAX_DISPLAY_SIZE)
        with open(file_path, 'rb') as f:
            self.scan_data = f.read(MAX_SCAN_SIZE)

        self.detected_type = detect_file_type(self.display_data)
        self.md5, self.sha1, self.sha256 = calculate_hashes(file_path)
        self.init_ui()

    def init_ui(self):
        main_layout = QtWidgets.QHBoxLayout()
        self.setLayout(main_layout)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        main_layout.addWidget(splitter)

        # Info Panel
        self.info_panel = QtWidgets.QFrame()
        self.info_panel.setMinimumWidth(250)
        self.info_panel.setMaximumWidth(500)
        self.info_panel.setStyleSheet("background-color: #222; padding: 8px;")
        info_layout = QtWidgets.QVBoxLayout()
        self.info_panel.setLayout(info_layout)

        real_ext = SIGNATURES.get(self.detected_type, {}).get("ext", "")
        given_ext = os.path.splitext(self.file_path)[1]
        mismatch = real_ext and real_ext.lower() != given_ext.lower()
        status = "Mismatch ⚠" if mismatch else "OK"

        info_text = f"""
File: {os.path.basename(self.file_path)}

Size: {self.full_size} bytes
Type: {self.detected_type}
Ext: {given_ext}
Status: {status}

MD5:
{self.md5}

SHA1:
{self.sha1}

SHA256:
{self.sha256}
"""
        label = QtWidgets.QLabel(info_text)
        label.setFont(QtGui.QFont("Consolas", 9))
        label.setStyleSheet("color: red;" if mismatch else "color: white;")
        label.setWordWrap(True)
        info_layout.addWidget(label)
        info_layout.addStretch()
        splitter.addWidget(self.info_panel)

        # Right area (Tabs + HEX)
        right_splitter = QtWidgets.QSplitter(QtCore.Qt.Vertical)

        self.tabs = QtWidgets.QTabWidget()
        self.tabs.setFixedHeight(120)  
        right_splitter.addWidget(self.tabs)

        # HEX View 
        self.hex_view = QtWidgets.QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(QtGui.QFont("Consolas", 10))
        self.hex_view.setStyleSheet("background-color: #1e1e1e; color: white;")
        right_splitter.addWidget(self.hex_view)

        splitter.addWidget(right_splitter)
        splitter.setSizes([300, 1000])

        self.populate_hex()
        self.create_tabs()

    def populate_hex(self):
        self.hex_view.setUpdatesEnabled(False)
        cursor = self.hex_view.textCursor()
        lines = format_hex_lines(self.display_data)

        header_hex = ""
        footer_hex = ""
        if self.detected_type in SIGNATURES:
            headers = SIGNATURES[self.detected_type]['headers']
            footers = SIGNATURES[self.detected_type]['footers']
            header_hex = headers[0] if headers else ""
            footer_hex = footers[0] if footers else ""

        for offset, hex_bytes, ascii_repr in lines:
            clean_hex = hex_bytes.replace(" ", "")
            line = f"{offset:08X}: {hex_bytes:<48} |{ascii_repr}|\n"

            if header_hex and clean_hex.startswith(header_hex):
                self.hex_view.setTextColor(QtGui.QColor("white"))
            elif footer_hex and footer_hex in clean_hex:
                self.hex_view.setTextColor(QtGui.QColor("white"))
            else:
                self.hex_view.setTextColor(QtGui.QColor("white"))

            cursor.insertText(line)

        self.hex_view.setUpdatesEnabled(True)

    def create_tabs(self):
        overview = QtWidgets.QLabel("Overview loaded.")
        metadata = QtWidgets.QLabel(self.get_metadata_text())
        findings = deep_scan(self.scan_data)
        if findings:
            text = "".join([f"{name} at 0x{offset:08X}\n" for name, offset in findings])
        else:
            text = "No embedded signatures found."
        deep_label = QtWidgets.QLabel(text)

        self.tabs.addTab(overview, "Overview")
        self.tabs.addTab(metadata, "Metadata")
        self.tabs.addTab(deep_label, "Deep Scan")

    def get_metadata_text(self):
        stat = os.stat(self.file_path)
        created = datetime.fromtimestamp(stat.st_ctime)
        modified = datetime.fromtimestamp(stat.st_mtime)
        return f"""
Created: {created}
Modified: {modified}
Path:
{os.path.abspath(self.file_path)}
"""


class WelcomeScreen(QtWidgets.QWidget):
    def __init__(self, open_callback):
        super().__init__()
        layout = QtWidgets.QVBoxLayout()
        self.setLayout(layout)
        layout.addStretch()

        self.button = QtWidgets.QPushButton("Select File to Analyze")
        self.button.setFixedSize(250, 60)
        self.button.setStyleSheet("""
            QPushButton {
                background-color:#444; color:white; font-weight:bold; border-radius:10px;
            }
            QPushButton:hover {
                background-color:#666;
            }
        """)
        self.button.clicked.connect(open_callback)

        wrapper = QtWidgets.QHBoxLayout()
        wrapper.addStretch()
        wrapper.addWidget(self.button)
        wrapper.addStretch()
        layout.addLayout(wrapper)
        layout.addStretch()


class App(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("HexDetective")
        self.resize(1300, 800)

        self.tabs = QtWidgets.QTabWidget()
        self.setCentralWidget(self.tabs)
        self.show_welcome()

        toolbar = self.addToolBar("Main")
        toolbar.setMovable(False)
        open_action = QtWidgets.QAction("Open File", self)
        open_action.triggered.connect(self.open_file)
        toolbar.addAction(open_action)

    def show_welcome(self):
        self.tabs.clear()
        welcome = WelcomeScreen(self.open_file)
        self.tabs.addTab(welcome, "Welcome")

    def open_file(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select File")
        if path:
            tab = FileTab(path)
            self.tabs.clear()
            self.tabs.addTab(tab, os.path.basename(path))


if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)
    app.setStyle("Fusion")

    palette = QtGui.QPalette()
    palette.setColor(QtGui.QPalette.Window, QtGui.QColor(30, 30, 30))
    palette.setColor(QtGui.QPalette.WindowText, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.Base, QtGui.QColor(45, 45, 45))
    palette.setColor(QtGui.QPalette.Text, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.Button, QtGui.QColor(45, 45, 45))
    palette.setColor(QtGui.QPalette.ButtonText, QtCore.Qt.white)
    app.setPalette(palette)

    window = App()
    window.show()
    sys.exit(app.exec_())