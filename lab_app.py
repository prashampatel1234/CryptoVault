"""Entry point for `streamlit run lab_app.py` (and Streamlit Community Cloud)."""

import runpy
from pathlib import Path

runpy.run_path(str(Path(__file__).parent / "cryptovault" / "lab" / "app.py"), run_name="__main__")
