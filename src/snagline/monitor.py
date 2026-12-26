# Copyright 2026 SNAGLINE contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The Monitor orchestrator -- fail-open by construction.

This is the heart of the adoption guarantee (project.md §1.2 / §4.6): a
monitoring library that can crash or stall the thing it monitors is a
non-starter. Therefore every ``observe`` and every ``emit`` call is wrapped so
that, by default (``fail_open=True``), any exception is logged and swallowed
rather than propagated. Only when ``fail_open=False`` is explicitly set do
exceptions propagate -- useful for tests and for callers who want strict
behavior.

Ingest locks are sharded by ``episode_id`` through the ``StateBackend``, so a
single Monitor can serve multiple episodes concurrently while events within
one episode serialize.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from snagline.calibration import (
    CalibrationPlan,
    build_plan,
    resolve_baseline_profile,
)
from snagline.config import (
    Config,
    validate_halt_timeout_s,
    validate_min_severity,
    validate_policy,
)
from snagline.detectors.base import Detector, has_sync_callable_method
from snagline.events import StepEvent
from snagline.risk import FailureRisk, _is_finite_number
from snagline.sinks.base import (
    AlertSink,
    bounded_post,
    make_post_pool,
    redacted_destination,
)
from snagline.state import StateBackend, default_state_backend

logger = logging.getLogger("snagline")

# Bump when the snapshot payload shape changes incompatibly (issue #91).
SNAPSHOT_FORMAT_VERSION = 1

# --- Enforcement policy (issue #93) -----------------------------------------
#
# Optional escalation layer that runs AFTER the sinks on every dispatched risk
# (documented ordering: detectors -> sinks -> policy), outside every episode
# lock. Three policies:
#
#   "observe"      detection only; today's behavior, zero added work.
#   "callback"     invoke a host-supplied callable wrapped fail-open.
#   "halt_webhook" POST the FailureRisk JSON to halt_url and surface the
#                  response directive as ``monitor.last_directive``.
#
# The halt webhook NEVER raises into the host loop and never blocks other
# episodes' ingest: on timeout, error, or dead endpoint the directive simply
# stays/defaults to "continue" (fail-open). We deliberately do not pause
# anything ourselves; the host decides what its own loop does with the
# directive (project.md §1.2).
DEFAULT_POLICY = "observe"
HALT_ACTION_CONTINUE = "continue"
HALT_ACTION_PAUSE = "pause"
VALID_HALT_ACTIONS = (HALT_ACTION_CONTINUE, HALT_ACTION_PAUSE)
# Cap on how many response-body bytes one halt consultation will read: the
# endpoint holds control, but a runaway body still cannot balloon memory.
_MAX_HALT_RESPONSE_BYTES = 65_536


@dataclass(frozen=True, slots=True)
class HaltDirective:
    """The latest control directive returned by the halt webhook (issue #93).

    ``action`` is ``"continue"`` or ``"pause"``; ``reason`` is the short
    string the endpoint supplied (structure only, no event content);
    ``timestamp`` is when the directive was received. Immutable and swapped
    atomically under a lock, so concurrent multi-episode use always reads a
    complete directive.
    """

    action: str = HALT_ACTION_CONTINUE
    reason: str = ""
    timestamp: float = 0.0


#: Upper bound on a plausible interval between two consecutive steps of one
#: episode (issue #532). Deltas past this are a clock-domain mismatch, not a
#: slow step: the shipped adapters stamp a process-local monotonic clock
#: (~1e3-1e5s) while epoch-based or cross-process sources are ~1.79e9s, so a
#: mixed episode jumps by ~10^9. A day is comfortably above any real tool call
#: and ~5 orders of magnitude below the jump it guards against.
_IMPLAUSIBLE_STEP_SECONDS = 86400.0


class _EpisodeClock:
    """Per-episode time-axis state (issue #92).

    Every field derives ONLY from ``StepEvent.timestamp`` values seen in
    ``ingest()`` -- no wall-clock reads anywhere, so replaying a trajectory
    reproduces identical risks. One instance per active episode.
    """

    __slots__ = ("last_ts", "elapsed", "idle_fired", "warned", "breached", "anchored")

    def __init__(self, first_ts: float) -> None:
        self.last_ts = first_ts
        self.elapsed = 0.0  # wall-clock span covered; last_ts only moves fwd
        self.idle_fired = False  # "idle_gap" fires once per episode
        self.warned = False  # budget warning fires once per episode
        self.breached = False  # budget breach fires once per episode
        # A clock built by ingest() is anchored: first_ts is a real timestamp
        # from this process, so the next event may measure a delta from it. A
        # clock rebuilt by restore_dict is not (see there).
        self.anchored = True


def _detector_key(index: int, detector: Any) -> str:
    """Stable per-position key for a detector inside a snapshot payload."""
    return f"{index}:{getattr(detector, 'name', type(detector).__name__)}"


def _detector_slot_order(key: str) -> tuple[int, int, str]:
    """Sort key recovering the numeric slot order of a snapshot detector key.

    ``sorted()`` on the raw ``"<index>:<name>"`` strings is lexicographic, so
    slot ``10`` lands between ``1`` and ``2``. Any monitor with 11+ detectors
    then compared two differently-ordered name lists in the ``strict_names``
    check, rejecting a matching composition and accepting a mismatched one
    (issue #217). Keys without an integer prefix cannot be placed by slot, so
    they sort after the numbered ones, deterministically by the raw key.
    """
    head, _, _ = key.partition(":")
    try:
        return (0, int(head), key)
    except ValueError:
        return (1, 0, key)


def _auto_calibration_plan(cfg: Config) -> CalibrationPlan | None:
    """Resolve the auto-calibration plan for ``cfg``, fail-open (issue #101).

    Returns None unless ``cfg.calibration == "auto"`` AND a usable baseline
    resolves; every failure mode (unknown value, missing baseline, unreadable
    file, derivation error) logs and falls back to the hand-tuned defaults so
    monitoring can never become worse than today because of calibration.

    Falling back to manual on an unknown value is deliberate (fail-open, never
    worse than today), but a typo'd "auto" -- "automatic", "atuo" -- would
    otherwise be invisible: the operator asked for auto-calibration and
    silently got the hand-tuned defaults. The docstring above lists the
    unknown-value path as one that logs; this makes that true, warning once
    without aborting startup the way log_format/policy do (issue #448).
    """
    mode = str(getattr(cfg, "calibration", "") or "").strip().lower()
    if mode != "auto":
        if mode not in ("", "manual"):
            logger.warning(
                "snagline: unknown calibration=%r; expected 'auto' or 'manual', "
                "using hand-tuned thresholds",
                getattr(cfg, "calibration", None),
            )
        return None
    try:
        profile = resolve_baseline_profile(cfg)
    except Exception as exc:
        logger.warning(
            "snagline: auto-calibration baseline unavailable (%s); "
            "using hand-tuned thresholds",
            exc,
        )
        return None
    if profile is None:
        logger.info(
            "snagline: calibration=auto without a BaselineProfile; "
            "keeping hand-tuned thresholds"
        )
        return None
    try:
        return build_plan(profile, cfg)
    except Exception as exc:
        logger.warning(
            "snagline: auto-calibration failed (%s); using hand-tuned thresholds",
            exc,
        )
        return None


class MonitorMetrics:
    """Self-observability counters for a Monitor (P3, item 10).

    Lets an operator see, without touching the host, how much traffic the
    monitor is handling and whether its detectors/sinks are faulting. Counts
    are incremented under a dedicated lock so concurrent ingest stays safe.
    """

    def __init__(self) -> None:
        self.events_ingested = 0
        self.risks_emitted = 0
        self.detector_errors = 0
        self.sink_errors = 0
        # Events rejected before detection: a non-string episode_id that would
        # otherwise crash ingest (issue #479). Counted so a silent drop stays
        # observable rather than inferred.
        self.events_dropped = 0
        # Enforcement faults (issue #93): callback raises and halt-webhook
        # timeouts/errors, counted separately from sink errors.
        self.policy_errors = 0

    def as_dict(self) -> dict:
        return {
            "events_ingested": self.events_ingested,
            "risks_emitted": self.risks_emitted,
            "detector_errors": self.detector_errors,
            "sink_errors": self.sink_errors,
            "policy_errors": self.policy_errors,
            "events_dropped": self.events_dropped,
        }
class Monitor:
    """The Monitor orchestrator -- fail-open by construction.

    This is the heart of the adoption guarantee (project.md §1.2 / §4.6): a
    monitoring library that can crash or stall the thing it monitors is a
    non-starter. Therefore every ``observe`` and every ``emit`` call is wrapped so
    that, by default (``fail_open=True``), any exception is logged and swallowed
    rather than propagated. Only when ``fail_open=False`` is explicitly set do
    exceptions propagate -- useful for tests and for callers who want strict
    behavior.

    Ingest locks are sharded by ``episode_id`` through the ``StateBackend``, so a
    single Monitor can serve multiple episodes concurrently while events within
    one episode serialize.
    """

    def __init__(
        self,
        detectors: list[Any] | None = None,
        sinks: list[Any] | None = None,
        *,
        fail_open: bool = True,
        state_backend: StateBackend | None = None,
        policy: str | None = None,
        policy_callback: Callable[[FailureRisk], None] | None = None,
        halt_url: str | None = None,
        halt_timeout_s: float | None = None,
        min_severity: float | None = None,
        calibration_plan: CalibrationPlan | None = None,
        config: Config | None = None,
    ) -> None:
        cfg = config or Config()
        if policy is not None:
            validate_policy(policy)
        if min_severity is not None:
            validate_min_severity(min_severity)
        if halt_timeout_s is not None:
            validate_halt_timeout_s(halt_timeout_s)

        self.detectors = list(detectors) if detectors is not None else []
        self.sinks = list(sinks) if sinks is not None else []
        self.fail_open = fail_open
        self.state_backend = state_backend if state_backend is not None else default_state_backend()
        if not hasattr(self.state_backend, "episode_lock"):
            raise ValueError("state_backend must provide episode_lock")
        self.policy = policy or cfg.policy
        validate_policy(self.policy)
        self.policy_callback = policy_callback
        self.halt_url = halt_url or cfg.halt_url
        self.halt_timeout_s = halt_timeout_s if halt_timeout_s is not None else cfg.halt_timeout_s
        self.min_severity = min_severity if min_severity is not None else cfg.min_severity
        self.calibration_plan = calibration_plan

        self._lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._events_ingested = 0
        self._events_dropped = 0
        self._risks_emitted = 0
        self._last_directive = HaltDirective()

    @classmethod
    def default(cls) -> Monitor:
        return cls()

    def ingest(self, event: StepEvent) -> None:
        with self._metrics_lock:
            self._events_ingested += 1

    def end_episode(self, episode_id: str) -> None:
        pass

    def metrics(self) -> dict[str, Any]:
        with self._metrics_lock:
            return {
                "events_ingested": self._events_ingested,
                "events_dropped": self._events_dropped,
                "risks_emitted": self._risks_emitted,
            }

    def snapshot_dict(self) -> dict[str, Any]:
        return {"version": SNAPSHOT_FORMAT_VERSION}

    def snapshot(self) -> str:
        return json.dumps(self.snapshot_dict())

    def restore_dict(self, state: dict[str, Any]) -> None:
        pass

    def restore(self, payload: str) -> None:
        self.restore_dict(json.loads(payload))
