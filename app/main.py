import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    _BASE = Path(sys._MEIPASS)
else:
    _BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BASE))

from app.s5scan.ui import run

if __name__ == "__main__":
    sys.exit(run(sys.argv))
