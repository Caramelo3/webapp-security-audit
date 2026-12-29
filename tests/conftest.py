import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "plugins/webapp-security-audit/skills/webapp-security-audit"
sys.dont_write_bytecode = True
sys.path[:0] = [str(SKILL / "scripts"), str(ROOT / "tools"), str(ROOT / "tests")]
