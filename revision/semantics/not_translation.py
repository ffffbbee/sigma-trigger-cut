"""Print the SQLite query each pySigma version generates for the rules of Section 7.

Run once in each environment of paper1/null_semantics/requirements_pysigma-1.5.0.txt and
requirements_pysigma-2.0.3.txt; the backend is used with no processing pipeline, so the query
is the backend's own translation of the condition:

    python revision/semantics/not_translation.py > revision/semantics/not_translation_pysigma-1.5.0.json
    python revision/semantics/not_translation.py > revision/semantics/not_translation_pysigma-2.0.3.json
"""
import importlib.metadata as md
import inspect
import json
import sys
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parents[2]
RULES = [
    "rules/windows/process_creation/proc_creation_win_svchost_uncommon_command_line_flags.yml",
    "rules/windows/powershell/powershell_script/posh_ps_web_request_cmd_and_cmdlets.yml",
]
src = inspect.getsource(sys.modules[sqliteBackend.__module__])
out = {"pySigma": md.version("pySigma"), "pySigma-backend-sqlite": md.version("pySigma-backend-sqlite"),
       "presence_field_in_backend_source": "presence_field" in src, "queries": {}}
for r in RULES:
    text = (ROOT / "corpus" / "sigma-corpus" / r).read_text(encoding="utf-8")
    out["queries"][r] = sqliteBackend().convert(SigmaCollection.from_yaml(text))
print(json.dumps(out, indent=1, ensure_ascii=False))
