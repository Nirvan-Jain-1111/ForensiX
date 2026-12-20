from pathlib import Path
import sys

from streamlit.web import cli as stcli


if __name__ == "__main__":
    app_path = Path(__file__).parent / "interface" / "app.py"
    sys.argv = ["streamlit", "run", str(app_path), *sys.argv[1:]]
    raise SystemExit(stcli.main())
