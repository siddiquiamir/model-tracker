"""
StatsWire Day-0 Canary Eval Suite & Silent Checkpoint Drift Detector.

24 original, programmatically verified frontier tasks across 4 categories:
  - agentic:     multi-step tool planning, dependency ordering, rollback & incident synthesis
  - coding:      subtle algorithmic Python tasks verified via isolated execution tests
  - constraints: strict multi-constraint formatting, checksum & adversarial resistance
  - visual_svg:  programmatic SVG spatial/geometric layout verified via XML & math invariants
"""

from .tasks import CANARY_TASKS, CATEGORIES, CanaryTask, verify_task

__all__ = ["CANARY_TASKS", "CATEGORIES", "CanaryTask", "verify_task"]
