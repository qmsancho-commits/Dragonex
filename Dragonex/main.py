import sys
from PySide6.QtWidgets import QApplication
from browser.window import BrowserWindow

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Dragonex")
    app.setOrganizationName("Dragonex")
    window = BrowserWindow()
    window.show()
    return app.exec()

if __name__ == "__main__":
    raise SystemExit(main())
