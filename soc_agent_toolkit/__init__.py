"""SOC Agent Toolkit: turn raw security logs into prioritized incidents.

    from soc_agent_toolkit import run_pipeline

    result = run_pipeline(open("alerts.json").read(), offline=True)
    for incident in result["incidents"]:
        print(incident["priority_tier"], incident["title"])
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("soc-agent-toolkit")
except PackageNotFoundError:
    __version__ = "unknown"

from .parser import parse_events
from .pipeline import run_pipeline

__all__ = ["__version__", "parse_events", "run_pipeline"]
