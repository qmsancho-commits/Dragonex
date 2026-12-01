import json, os, sys
from pathlib import Path
from urllib.parse import quote, urlparse
from PySide6.QtCore import QUrl, Qt, QStandardPaths
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (QMainWindow, QTabWidget, QToolBar, QLineEdit, QMessageBox,
    QVBoxLayout, QWidget, QLabel, QDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QMenu, QFileDialog, QInputDialog)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import (QWebEngineProfile, QWebEnginePage, QWebEngineUrlRequestInterceptor)
from database.database import Database
from security.risk_assessment import assess_url
from security.adblock import DomainFilter
from security.hash_scanner import HashScanner
from security.quarantine import Quarantine

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
CONFIG = ROOT / "config"

def user_data_dir():
    p = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Dragonex"
    p.mkdir(parents=True, exist_ok=True)
    return p

class RequestFilter(QWebEngineUrlRequestInterceptor):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.count = 0
    def interceptRequest(self, info):
        url = info.requestUrl().toString()
        s = self.owner.settings
        if self.owner.filter.blocked(url, s.get("ad_blocking", True), s.get("tracker_blocking", True)):
            info.block(True)
            self.count += 1
            self.owner.db.log("Request filter", "INFO", "Blocked request: " + url[:400])

class BrowserTab(QWidget):
    def __init__(self, owner, url="dragonex://home"):
        super().__init__()
        self.owner = owner
        self.view = QWebEngineView(self)
        self.view.setPage(QWebEnginePage(owner.profile, self.view))
        layout = QVBoxLayout(self); layout.setContentsMargins(0,0,0,0); layout.addWidget(self.view)
        self.view.urlChanged.connect(lambda u: owner.update_address(self, u))
        self.view.titleChanged.connect(lambda t: owner.update_title(self, t))
        self.view.loadFinished.connect(lambda ok: owner.page_loaded(self, ok))
        self.view.setUrl(QUrl(url) if url != "dragonex://home" else QUrl("about:blank"))
        if url == "dragonex://home":
            self.view.setHtml(owner.home_html())

class BrowserWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Dragonex")
        self.resize(1360, 850)
        self.db = Database()
        self.settings_path = user_data_dir() / "settings.json"
        if not self.settings_path.exists():
            self.settings_path.write_text((CONFIG / "settings.json").read_text(encoding="utf-8"), encoding="utf-8")
        self.settings = json.loads(self.settings_path.read_text(encoding="utf-8"))
        self.filter = DomainFilter(CONFIG / "security.json")
        self.scanner = HashScanner(CONFIG / "security.json")
        self.quarantine = Quarantine(user_data_dir())
        self.profile = QWebEngineProfile("DragonexProfile", self)
        self.profile.setPersistentStoragePath(str(user_data_dir() / "webdata"))
        self.profile.setCachePath(str(user_data_dir() / "cache"))
        self.interceptor = RequestFilter(self)
        self.profile.setUrlRequestInterceptor(self.interceptor)
        self.profile.downloadRequested.connect(self.download_requested)
        self.tabs = QTabWidget(); self.tabs.setTabsClosable(True); self.tabs.setMovable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.tab_changed)
        self.setCentralWidget(self.tabs)
        self.make_toolbar()
        self.setStyleSheet("""
        QMainWindow,QWidget { background:#101a2b; color:#e7edf7; font-family:Segoe UI; }
        QToolBar { background:#17263d; border:0; spacing:7px; padding:8px; }
        QToolButton { color:#e7edf7; padding:7px; }
        QLineEdit { background:#263852; color:white; border:1px solid #49617e; border-radius:9px; padding:9px; }
        QTabWidget::pane { border:0; } QTabBar::tab { background:#1b2b43; padding:9px 16px; }
        QTabBar::tab:selected { background:#2b4668; }
        """)
        self.new_tab()

    def make_toolbar(self):
        bar = QToolBar("Navigation"); bar.setMovable(False); self.addToolBar(bar)
        for label, fn in [("←", self.back), ("→", self.forward), ("↻", self.reload), ("⌂", self.home)]:
            a = QAction(label, self); a.triggered.connect(fn); bar.addAction(a)
        self.address = QLineEdit(); self.address.setPlaceholderText("Search or enter a website address")
        self.address.returnPressed.connect(self.navigate)
        bar.addWidget(self.address)
        for label, fn in [("+ Tab", self.new_tab), ("★", self.bookmark), ("History", self.show_history),
                          ("Downloads", self.show_downloads), ("Security", self.show_security),
                          ("Settings", self.show_settings)]:
            a = QAction(label, self); a.triggered.connect(fn); bar.addAction(a)

    def current(self):
        w = self.tabs.currentWidget()
        return w if isinstance(w, BrowserTab) else None

    def new_tab(self, url="dragonex://home"):
        tab = BrowserTab(self, url); self.tabs.addTab(tab, "New tab"); self.tabs.setCurrentWidget(tab)

    def close_tab(self, index):
        if self.tabs.count() == 1:
            self.current().view.setHtml(self.home_html()); self.tabs.setTabText(0, "New tab"); return
        w = self.tabs.widget(index); self.tabs.removeTab(index); w.deleteLater()

    def navigate(self):
        text = self.address.text().strip()
        if not text: return
        if "://" not in text and (" " in text or "." not in text):
            url = self.settings["search_engine"].replace("{query}", quote(text))
        else:
            url = text if "://" in text else "https://" + text
        result = assess_url(url)
        if result["score"] >= 75 and self.settings.get("warn_on_high_risk", True):
            answer = QMessageBox.warning(self, "Dragonex security warning",
                f"{result['category']} · {result['score']}/100\\n" + "\\n".join(result["reasons"]) +
                "\\n\\n" + result["note"] + "\\n\\nContinue to this website?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
            if answer != QMessageBox.StandardButton.Yes: return
        self.current().view.setUrl(QUrl(url))

    def back(self):
        if self.current(): self.current().view.back()
    def forward(self):
        if self.current(): self.current().view.forward()
    def reload(self):
        if self.current(): self.current().view.reload()
    def home(self):
        if self.current(): self.current().view.setHtml(self.home_html())
    def update_address(self, tab, url):
        if tab is self.current(): self.address.setText(url.toString())
    def update_title(self, tab, title):
        i = self.tabs.indexOf(tab)
        if i >= 0: self.tabs.setTabText(i, (title or "New tab")[:24])
    def page_loaded(self, tab, ok):
        if ok:
            url = tab.view.url().toString()
            if url and url != "about:blank":
                self.db.add_history(url, tab.view.title())
    def tab_changed(self, _):
        if self.current(): self.address.setText(self.current().view.url().toString())

    def home_html(self):
        return """<!doctype html><html><head><meta charset='utf-8'><style>
        body{margin:0;background:#101a2b;color:#eaf2ff;font:16px Segoe UI;display:grid;place-items:center;height:100vh}
        main{text-align:center}h1{font-size:52px;letter-spacing:4px;color:#75baff;margin:0}
        p{color:#aabbd2}small{color:#7188a5}</style></head><body><main>
        <h1>DRAGONEX</h1><p>Your web. With an extra layer of awareness.</p>
        <small>Enter a search or web address in the navigation bar.</small></main></body></html>"""

    def bookmark(self):
        if not self.current(): return
        url = self.current().view.url().toString()
        self.db.add_bookmark(url, self.current().view.title())
        self.statusBar().showMessage("Bookmark saved", 2500)

    def table_dialog(self, title, headers, rows):
        d = QDialog(self); d.setWindowTitle(title); d.resize(850, 500)
        layout = QVBoxLayout(d); table = QTableWidget(len(rows), len(headers))
        table.setHorizontalHeaderLabels(headers); table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, row in enumerate(rows):
            for c, value in enumerate(row): table.setItem(r,c,QTableWidgetItem(str(value)))
        layout.addWidget(table); d.exec()

    def show_history(self):
        self.table_dialog("Dragonex History", ["URL","Title","Visited"], self.db.history())

    def show_downloads(self):
        self.table_dialog("Download Manager", ["File","Source","Status"], self.download_rows)

    def show_security(self):
        logs = self.db.logs()
        d = QDialog(self); d.setWindowTitle("Dragonex Security Centre"); d.resize(850,520)
        layout = QVBoxLayout(d)
        layout.addWidget(QLabel(f"Blocked requests this session: {self.interceptor.count}"))
        if self.current():
            u = self.current().view.url().toString()
            risk = assess_url(u)
            layout.addWidget(QLabel(f"Current page: {risk['category']} · score {risk['score']}/100"))
            layout.addWidget(QLabel(risk["note"] + ("\\n" + "\\n".join(risk["reasons"]) if risk["reasons"] else "")))
        table = QTableWidget(len(logs),4); table.setHorizontalHeaderLabels(["Category","Severity","Event","Time"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r,row in enumerate(logs):
            for c,v in enumerate(row): table.setItem(r,c,QTableWidgetItem(str(v)))
        layout.addWidget(table); d.exec()

    def show_settings(self):
        keys = ["homepage","search_engine","download_dir","ad_blocking","tracker_blocking","warn_on_high_risk"]
        for key in keys:
            old = self.settings.get(key)
            if isinstance(old, bool):
                val, ok = QInputDialog.getItem(self, "Settings", key, ["True","False"], 0 if old else 1, False)
                if ok: self.settings[key] = val == "True"
            else:
                val, ok = QInputDialog.getText(self, "Settings", key, text=str(old))
                if ok and val.strip(): self.settings[key] = val.strip()
        self.settings_path.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        self.statusBar().showMessage("Settings saved", 3000)

    @property
    def download_rows(self):
        return getattr(self, "_download_rows", [])

    def download_requested(self, item):
        name = item.downloadFileName()
        folder = Path(os.path.expandvars(self.settings.get("download_dir", str(Path.home() / "Downloads"))))
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / name
        if target.exists():
            target = folder / (target.stem + "_" + str(len(self.download_rows)+1) + target.suffix)
        item.setDownloadDirectory(str(folder)); item.setDownloadFileName(target.name)
        item.accept()
        if not hasattr(self, "_download_rows"): self._download_rows = []
        row = [target.name, item.url().toString(), "Downloading"]
        self._download_rows.append(row)
        item.isFinishedChanged.connect(lambda: self.scan_download(target, row, item))

    def scan_download(self, path, row, item):
        if not path.exists(): row[2] = "Download failed"; return
        try:
            result = self.scanner.scan(path)
            row[2] = result["status"] + " · " + result["engine"]
            self.db.log("Download scan", result["status"], f"{path.name}: {result}")
            if result["status"] == "DETECTED":
                isolated = self.quarantine.isolate(path)
                row[2] = "QUARANTINED"
                self.db.log("Quarantine", "CRITICAL", f"{path.name} moved to {isolated}")
                QMessageBox.critical(self, "Dragonex quarantine", f"A threat was detected. The file was isolated in:\\n{isolated}")
            elif result["status"] == "UNVERIFIED":
                self.db.log("Download scan", "WARNING", f"{path.name} is unverified")
                self.statusBar().showMessage(f"{path.name}: UNVERIFIED. No antivirus engine available.", 8000)
        except Exception as e:
            row[2] = "UNVERIFIED · scan error"
            self.db.log("Download scan", "ERROR", str(e))
