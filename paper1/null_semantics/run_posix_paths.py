"""Run paper1/field_deletion/ablation_run.py unmodified, with glob returning forward slashes.

ablation_run.py ran on POSIX and cuts rule paths by string prefix; on Windows glob returns
backslashes after the prefix, so the per-rule lookup in --results misses every rule. This wrapper
changes only that, then executes the script as __main__ with the given arguments.

    python run_posix_paths.py <ablation_run.py> --sigma <checkout> --results <csv>
"""
import glob, runpy, sys
from pathlib import Path
_g = glob.glob
glob.glob = lambda *a, **k: [p.replace("\\", "/") for p in _g(*a, **k)]
script = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(script.parent))
sys.argv = [str(script)] + sys.argv[2:]
runpy.run_path(str(script), run_name="__main__")
