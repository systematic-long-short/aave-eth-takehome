from __future__ import annotations

import math
from statistics import mean

from aavebench import FLAT, Model, Signal, Tick


class ModelSubmission(Model):
    def on_tick(self, tick: Tick) -> Signal | None:
        recent = tick.funding_rate_recent or (tick.hyperliquid_funding_rate,)
        expected = mean(recent)
        if tick.has_stale_data or math.isnan(expected):
            return FLAT
        return Signal(target_size=0.25 if expected > 0 else 0.0, confidence=0.5)
