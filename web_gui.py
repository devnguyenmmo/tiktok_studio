import sys
from gui_bridge import WEB_GUI_PORT, launch_web_gui


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    open_browser = "--no-browser" not in sys.argv[1:]
    launch_web_gui(host="0.0.0.0", port=WEB_GUI_PORT, open_browser=open_browser)

